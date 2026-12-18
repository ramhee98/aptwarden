"""Orchestrates a run: refresh sources, inventory hosts, match, enrich, persist."""

from __future__ import annotations

import fcntl
import logging
import secrets
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from aptwarden import docker, inventory, pins, statuspage
from aptwarden import log as aplog
from aptwarden.cache import Cache
from aptwarden.config import Config, HostConfig, parse_duration
from aptwarden.docker.registry import RegistryClient
from aptwarden.enrich import enrich
from aptwarden.enrich.cvss import CvssLookup
from aptwarden.enrich.kev import Kev
from aptwarden.http import HttpClient
from aptwarden.matcher import mark_missing_sources, merge
from aptwarden.models import Finding, HostInventory
from aptwarden.notify import Dispatcher, HostChanges, Notifier
from aptwarden.patch import window
from aptwarden.patch.runner import (
    ALERT_STATUSES,
    CHANGED_STATUSES,
    NEEDS_SNAPSHOT_STATUSES,
    HostPatchResult,
    PatchRunner,
    save_result,
)
from aptwarden.snapshot import NoSnapshots, SnapshotError, SnapshotProvider, SnapshotRef
from aptwarden.sources import CORE_SOURCES, Source, SourceStatus, build_sources
from aptwarden.state import HostRecord, State, utcnow
from aptwarden.transport import TransportFactory

log = logging.getLogger(__name__)


# A dependency ending in one of these makes its dependents skip the run, and the run
# ends as "partial" (exit status 1). An abort changed nothing, but the host was not
# patched; it only gets a mail when its reason is new.
FAILED_DEPENDENCY = ALERT_STATUSES | {"aborted"}


def order_by_dependencies(hosts: list[HostConfig]) -> list[HostConfig]:
    """Dependencies within ``hosts`` first, otherwise the given (config) order.
    Dependencies outside ``hosts`` are ignored. Cycles are rejected at config
    load."""
    names = {h.name for h in hosts}
    placed: set[str] = set()
    ordered: list[HostConfig] = []
    pending = list(hosts)
    while pending:
        for h in pending:
            if all(d in placed or d not in names for d in h.depends_on):
                ordered.append(h)
                placed.add(h.name)
                pending.remove(h)
                break
        else:  # unreachable with a validated config; keep the rest as given
            ordered += pending
            break
    return ordered


def new_run_id() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(2)


@dataclass
class RunReport:
    run_id: str
    command: str
    started_at: str
    finished_at: str = ""
    status: str = "running"  # ok | partial | failed
    sources: list[SourceStatus] = field(default_factory=list)
    hosts: list[HostRecord] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    changes: dict[str, HostChanges] = field(default_factory=dict)
    patches: list[HostPatchResult] = field(default_factory=list)
    inventories: dict[str, HostInventory] = field(default_factory=dict)  # not persisted

    @property
    def data_available(self) -> bool:
        return any(s.ok for s in self.sources if s.name in CORE_SOURCES)


def host_notes(inv: HostInventory, findings: list[Finding] | None = None) -> list[str]:
    notes = list(inv.notes)
    missing: dict[str, list[Finding]] = {}
    for f in findings or []:
        if f.missing_source:
            missing.setdefault(f.missing_source, []).append(f)
    for repos, found in sorted(missing.items()):
        packages = len({f.source_package for f in found})
        notes.append(f"apt sources lack {repos}: {len(found)} fixable vulnerabilities in "
                     f"{packages} packages cannot be installed until it is added")
    if unreadable := inv.facts.get("apt_sources_unreadable"):
        notes.append(inventory.unreadable_note(unreadable.split()))
    if note := inventory.support_note(inv):
        notes.append(note)
    if inv.facts.get("reboot_required") == "yes":
        pkgs = inv.facts.get("reboot_required_pkgs", "").split()
        notes.append("reboot required" + (f" by {', '.join(pkgs)}" if pkgs else ""))
    if inv.facts.get("unattended_upgrade_periodic", "0") not in ("", "0"):
        notes.append("unattended-upgrades is active (patches bypass aptwarden's safety net)")
    if inv.docker is not None:
        notes += inv.docker.notes()
    return notes


class Runner:
    def __init__(self, cfg: Config, *, offline: bool = False, http: HttpClient | None = None,
                 transports: TransportFactory | None = None,
                 notifiers: list[Notifier] | None = None,
                 providers: Callable[[HostConfig], SnapshotProvider] | None = None,
                 patch_runner: PatchRunner | None = None):
        self.cfg = cfg
        self._notifiers = notifiers
        self._providers = providers
        self._patch_runner = patch_runner
        self._proxmox = None
        self.offline = offline
        self.http = http or HttpClient()
        self._transports = transports
        self.cache = Cache(cfg.cache_dir / "cache.db")
        self.state = State(cfg.state_dir / "state.db")
        self.sources: list[Source] = build_sources(cfg.sources, self.cache, self.http, offline,
                                                   state=self.state, base_dir=cfg.base_dir)
        cvss_cfg = cfg.enrich["cvss"]
        self.cvss = (CvssLookup(cvss_cfg, self.cache, self.http, offline, cfg.base_dir)
                     if cvss_cfg.get("enabled", True) else None)
        kev_cfg = cfg.enrich["kev"]
        self.kev = Kev(kev_cfg, self.cache, self.http, offline) if kev_cfg.get("enabled") else None

    def close(self) -> None:
        self.cache.close()
        self.state.close()

    def covering_sources(self, inv: HostInventory) -> list[str]:
        """Core sources with vulnerability data for the host's release. Live
        sources (OSV) do not count offline."""
        return [s.name for s in self.sources
                if s.name in CORE_SOURCES and not (self.offline and s.live) and s.covers(inv)]

    def refresh(self, force: bool = False) -> list[SourceStatus]:
        statuses = [s.refresh(force) for s in self.sources]
        if self.kev is not None:
            statuses.append(self.kev.refresh(force))
        return statuses

    def collect(self, hosts: list[HostConfig], enforce_pins: bool = False
                ) -> dict[str, HostInventory | Exception]:
        """Inventory the hosts. ``enforce_pins`` also brings each host's pins for
        blocked versions in line (policy.enforce_block); reports do, checks don't."""
        factory = self._transports or TransportFactory()
        definitions = self.definitions() if enforce_pins else []

        def one(h: HostConfig):
            transport = factory.create(h)
            try:
                inv = inventory.collect(transport)
                if enforce_pins:
                    inv.notes += pins.enforce(transport, h, inv, definitions).notes()
                if h.docker["enabled"]:
                    inv.docker = docker.collect(transport, h.ssh.helper)
                return inv
            except Exception as e:  # noqa: BLE001 - one broken host must not stop the run
                if not isinstance(e, inventory.InventoryError):
                    log.exception("inventory crashed", extra={"host": h.name})
                return e
            finally:
                transport.close()

        try:
            with ThreadPoolExecutor(max_workers=self.cfg.max_parallel) as pool:
                return dict(zip([h.name for h in hosts], pool.map(one, hosts), strict=True))
        finally:
            if self._transports is None:
                factory.cleanup()

    def report(self, hosts: list[HostConfig], *, force_refresh: bool = False,
               notify: bool = True) -> RunReport:
        return self._lifecycle(RunReport(new_run_id(), "report", utcnow()), notify,
                               lambda run: self._report(run, hosts, force_refresh))

    def patch(self, hosts: list[HostConfig], *, dry_run: bool = False,
              ignore_window: bool = False, notify: bool = True,
              now: datetime | None = None, severities: list[str] | None = None) -> RunReport:
        """``severities`` overrides each host's auto_patch_severities for this run
        only (manual runs); everything else in the policy still applies."""
        command = "patch --dry-run" if dry_run else "patch"
        run = RunReport(new_run_id(), command, utcnow())
        if severities is not None:
            run.notes.append("manual severity override for this run: "
                             + ", ".join(severities))
        return self._lifecycle(run, notify, lambda run: self._patch(
            run, hosts, dry_run, ignore_window, now, severities))

    def _lifecycle(self, run: RunReport, notify: bool, body) -> RunReport:
        token = aplog.run_id_var.set(run.run_id)
        self.state.start_run(run.run_id, run.command)
        try:
            body(run)
            if notify:
                errors = Dispatcher(self.cfg, self.state, self._notifiers).dispatch(run)
                if errors:
                    run.notes += [f"notification failed: {e}" for e in errors]
                    if run.status == "ok":
                        run.status = "partial"
        except BaseException:
            run.status = "failed"
            raise
        finally:
            run.finished_at = utcnow()
            self.state.finish_run(run.run_id, run.status, {
                "sources": [s.to_dict() for s in run.sources],
                "notes": run.notes,
                "hosts": [h.host for h in run.hosts],
                "patches": [{"host": p.host, "status": p.status} for p in run.patches],
            })
            self.state.prune(self.cfg.keep_runs)
            statuspage.write(self.cfg, self.state)
            aplog.run_id_var.reset(token)
        return run

    def _report(self, run: RunReport, hosts: list[HostConfig], force_refresh: bool,
                enforce_pins: bool = True) -> None:
        log.info("run started", extra={"command": run.command, "hosts": len(hosts)})
        run.sources = self.refresh(force_refresh)
        for s in run.sources:
            if not s.ok:
                log.error("source unavailable", extra={"source": s.name, "error": s.message})

        collected, findings = self._scan(run, hosts, enforce_pins)
        run.inventories = {n: r for n, r in collected.items() if isinstance(r, HostInventory)}
        if self.cvss is not None and self.cvss.pending:
            run.notes.append(f"{self.cvss.pending} CVEs still waiting for a CVSS lookup "
                             "(NVD rate limit, continues next run; an NVD API key speeds this up)")

        by_name = {h.name: h for h in hosts}
        for name, result in collected.items():
            run.changes[name] = self._changes(name, None if isinstance(result, Exception)
                                              else findings[name])
            if isinstance(result, Exception):
                log.error("host failed", extra={"host": name, "error": str(result)})
            record = self._record(run, by_name[name], result, findings.get(name))
            self.state.save_host(run.run_id, record)
            run.hosts.append(record)

        failed_hosts = sum(1 for h in run.hosts if not h.ok)
        if not run.data_available or (run.hosts and failed_hosts == len(run.hosts)):
            run.status = "failed"
        elif failed_hosts or any(not s.ok for s in run.sources):
            run.status = "partial"
        else:
            run.status = "ok"
        log.info("run finished", extra={"status": run.status, "hosts": len(run.hosts),
                                        "failed_hosts": failed_hosts})

    def _scan(self, run: RunReport, hosts: list[HostConfig], enforce_pins: bool
              ) -> tuple[dict[str, HostInventory | Exception], dict[str, list[Finding]]]:
        """Inventory and match ``hosts`` against the sources refreshed for ``run``:
        per host its inventory or the error that makes it a failed scan, and the
        findings of each host scanned."""
        collected = self.collect(hosts, enforce_pins)
        for name, result in collected.items():
            if isinstance(result, HostInventory) and not self.covering_sources(result):
                # without data the host would show 0 findings and look clean
                collected[name] = inventory.InventoryError(
                    f"no vulnerability source covers {result.release_label()}")
        inventories = [v for v in collected.values() if isinstance(v, HostInventory)]

        # Live sources (OSV) update the status object returned by refresh() while
        # matching, so run.sources reflects query failures too.
        per_source = [(src.priority, src.match(inventories)) for src in self.sources]
        # A live source whose query failed has no data this run. Hosts only it
        # covers (Ubuntu: only OSV) would show 0 findings and look clean.
        failed_live = {st.name: st.message for st in run.sources if not st.ok
                       and any(src.live and src.name == st.name for src in self.sources)}
        if failed_live:
            for inv in list(inventories):
                covering = self.covering_sources(inv)
                if covering and all(name in failed_live for name in covering):
                    collected[inv.host] = inventory.InventoryError(
                        f"no vulnerability data for {inv.release_label()}: "
                        + "; ".join(f"{n}: {failed_live[n] or 'failed'}" for n in covering))
                    inventories.remove(inv)

        findings = {
            inv.host: merge([(prio, res.get(inv.host, [])) for prio, res in per_source])
            for inv in inventories
        }
        tracker = next((s for s in self.sources if s.name == "debian_tracker"), None)
        if tracker is not None and tracker.has_data():
            for inv in inventories:
                if inv.distro != "debian":
                    continue  # the tracker's repositories are Debian's; OSV marks Ubuntu Pro
                mark_missing_sources(findings[inv.host], inv.apt_suites(),
                                     lambda src, rel=inv.codename: tracker.repositories(src, rel))
        enrich(findings, self.cvss, self.kev, {inv.host: inv.distro for inv in inventories})
        try:
            self.check_images(hosts, inventories)
        except Exception:  # noqa: BLE001 - the package scan stands without it
            log.exception("docker update check crashed")
            run.notes.append("docker update check failed, see the log")
        return collected, findings

    def check_images(self, hosts: list[HostConfig], inventories: list[HostInventory]) -> None:
        """Ask the registries whether the containers' tags have newer images
        (hosts with docker.check_updates; not offline)."""
        check = {h.name for h in hosts if h.docker["check_updates"]}
        docker_invs = [inv.docker for inv in inventories
                       if inv.docker is not None and not inv.docker.error]
        if not docker_invs:
            return
        client = RegistryClient(self.http, self.cfg.docker["registries"], self.cache,
                                parse_duration(self.cfg.docker["check_interval"]))
        wanted: dict[str, docker.ImageRef] = {}
        for inv in inventories:
            if inv.docker is None or inv.docker.error:
                continue
            refs = docker.classify(inv.docker, client.registries)
            if self.offline or inv.host not in check:
                continue
            wanted.update(refs)
        if not wanted:
            return
        results = client.digests(list(wanted.values()))
        for inv in inventories:
            if inv.docker is not None and not inv.docker.error and inv.host in check:
                docker.apply_digests(inv.docker, results)

    def _record(self, run: RunReport, h: HostConfig, result: HostInventory | Exception,
                findings: list[Finding] | None) -> HostRecord:
        if isinstance(result, Exception):
            return HostRecord(run.run_id, h.name, h.address, False, str(result), {}, [],
                              utcnow())
        warnings = [w for src in self.sources
                    for w in getattr(src, "host_warnings", {}).get(h.name, [])]
        self.state.mark_seen(h.name, findings)
        return HostRecord(run.run_id, h.name, h.address, True, None, result.summary(),
                          warnings + host_notes(result, findings), result.collected_at,
                          findings)

    def _changes(self, host: str, findings: list[Finding] | None) -> HostChanges:
        """Compare with the stored history. ``findings`` is None if the scan failed.
        Findings are compared by (source package, vulnerability), so an upgrade
        that leaves a vulnerability open is not reported as new."""
        previous = self.state.latest(host)
        if findings is None:
            return HostChanges(newly_failed=previous is None or previous.ok)
        last_ok = previous if previous is not None and previous.ok \
            else self.state.latest(host, ok_only=True)
        if last_ok is None:
            return HostChanges(first_scan=True)
        before = {(f.source_package, f.vuln_id) for f in last_ok.findings}
        now = {(f.source_package, f.vuln_id) for f in findings}
        return HostChanges(
            new=[f for f in findings if (f.source_package, f.vuln_id) not in before],
            resolved=[f for f in last_ok.findings if (f.source_package, f.vuln_id) not in now],
            recovered=previous is not None and not previous.ok,
        )

    # --- patching ---------------------------------------------------------------

    def provider(self, host: HostConfig) -> SnapshotProvider:
        if self._providers is not None:
            return self._providers(host)
        snap = host.snapshot
        if snap["provider"] == "none":
            return NoSnapshots()
        from aptwarden.snapshot.proxmox import ProxmoxClient, ProxmoxSnapshots

        if self._proxmox is None:
            self._proxmox = ProxmoxClient(self.cfg.proxmox, self.cfg.base_dir)
        return ProxmoxSnapshots(self._proxmox, snap.get("node") or self.cfg.proxmox["node"],
                                snap["type"], snap["vmid"], self.cfg.snapshots["vmstate"])

    def definitions(self):
        custom = next((s for s in self.sources if s.name == "custom"), None)
        return custom.definitions() if custom is not None else []

    def _eligible(self, hosts: list[HostConfig], dry_run: bool, ignore_window: bool,
                  now: datetime | None) -> tuple[list[HostConfig], list[tuple[str, str]]]:
        eligible, skipped = [], []
        for h in hosts:
            modes = set(h.policy["modes"])
            if dry_run and not modes & {"dry-run", "patch"}:
                skipped.append((h.name, "dry-run not enabled for this host (policy.modes)"))
            elif not dry_run and "patch" not in modes:
                skipped.append((h.name, "patching not enabled for this host (policy.modes)"))
            elif not dry_run and not ignore_window and not window.in_any(
                    h.policy["window"], now, h.policy.get("timezone")):
                skipped.append((h.name, "outside the maintenance window"))
            else:
                eligible.append(h)
        return eligible, skipped

    def _patch(self, run: RunReport, hosts: list[HostConfig], dry_run: bool,
               ignore_window: bool, now: datetime | None,
               severities: list[str] | None = None) -> None:
        eligible, skipped = self._eligible(hosts, dry_run, ignore_window, now)
        for name, reason in skipped:
            run.patches.append(HostPatchResult(name, run.run_id, dry_run, "skipped",
                                               reason=reason))
        if not eligible:
            run.status = "ok"
            return
        lock = None if dry_run else _PatchLock(self.cfg.state_dir / "patch.lock")
        try:
            self._report(run, eligible, False, enforce_pins=not dry_run)
            runner = self._patch_runner or PatchRunner(self.state, self.definitions())
            factory = self._transports or TransportFactory()
            ordered = order_by_dependencies(eligible)
            names = {h.name for h in ordered}
            if any(d in names for h in ordered for d in h.depends_on):
                run.notes.append("patch order: " + ", ".join(h.name for h in ordered))
                if dry_run:
                    run.notes += [
                        f"{h.name} is skipped if {', '.join(d for d in h.depends_on if d in names)}"
                        " fails" for h in ordered if any(d in names for d in h.depends_on)]
            done: dict[str, HostPatchResult] = {}
            blocked: set[str] = set()  # skipped because a dependency failed
            try:
                for h in ordered:
                    failed = next((d for d in h.depends_on if d in blocked or (
                        d in done and done[d].status in FAILED_DEPENDENCY)), None)
                    if failed:
                        status = "skipped" if failed in blocked else done[failed].status
                        result = HostPatchResult(h.name, run.run_id, dry_run, "skipped",
                                                 reason=f"dependency {failed} {status}")
                        blocked.add(h.name)
                        log.warning("patch skipped", extra={"host": h.name,
                                                            "reason": result.reason})
                        result.finished_at = result.started_at
                        if not dry_run:
                            save_result(self.state, result)
                    else:
                        if severities is not None:
                            h = replace(h, policy={**h.policy,
                                                   "auto_patch_severities": severities,
                                                   "severity_override": True})
                        result = self._patch_host(run, h, runner, factory, dry_run)
                    done[h.name] = result
                    run.patches.append(result)
            finally:
                if self._transports is None:
                    factory.cleanup()
            if not dry_run:
                self._rescan(run, [h for h in ordered if h.name in done
                                   and done[h.name].status in CHANGED_STATUSES])
                run.notes += self.cleanup_snapshots(eligible)
        finally:
            if lock:
                lock.release()
        if any(p.status in FAILED_DEPENDENCY for p in run.patches) and run.status == "ok":
            run.status = "partial"

    def _rescan(self, run: RunReport, hosts: list[HostConfig]) -> None:
        """Scan the hosts whose packages the run may have changed once more, so their
        record of this run (status page, alerts, the next report's comparison) shows
        them after patching, not before. A failed scan keeps the one before."""
        if not hosts:
            return
        log.info("scan after patching", extra={"hosts": len(hosts)})
        try:
            collected, findings = self._scan(run, hosts, enforce_pins=True)
        except Exception as e:  # noqa: BLE001 - the patching is done, keep its results
            log.exception("scan after patching crashed")
            collected = dict.fromkeys((h.name for h in hosts), e)
        for h in hosts:
            result = collected[h.name]
            if isinstance(result, Exception):
                log.warning("scan after patching failed",
                            extra={"host": h.name, "error": str(result)})
                run.notes.append(f"{h.name}: scan after patching failed, its findings are "
                                 f"from before patching until the next report: {result}")
                continue
            record = self._record(run, h, result, findings[h.name])
            self.state.save_host(run.run_id, record, replace=True)
            run.hosts = [record if r.host == h.name else r for r in run.hosts]
            run.inventories[h.name] = result

    def _patch_host(self, run: RunReport, h: HostConfig, runner: PatchRunner,
                    factory: TransportFactory, dry_run: bool) -> HostPatchResult:
        record = next((r for r in run.hosts if r.host == h.name), None)
        inv = run.inventories.get(h.name)
        if record is None or not record.ok or inv is None:
            return HostPatchResult(h.name, run.run_id, dry_run, "skipped",
                                   reason=f"scan failed: {record.error if record else '?'}")
        if not run.data_available:
            return HostPatchResult(h.name, run.run_id, dry_run, "skipped",
                                   reason="no vulnerability data available")
        transport = factory.create(h)
        try:
            try:
                provider = self.provider(h)
            except SnapshotError as e:
                return HostPatchResult(h.name, run.run_id, dry_run, "aborted", "preflight",
                                       reason=str(e))
            try:
                return runner.run(h, inv, record.findings, run.run_id, transport, provider,
                                  dry_run)
            except Exception as e:  # noqa: BLE001 - one host must not stop the run
                # The patch runner handles its own failures; what gets here is e.g. a
                # result that could not be stored. Nobody knows what happened to the
                # host, so it needs a human: "failed" raises the alert and keeps hosts
                # depending on it from being patched.
                log.exception("patch run crashed", extra={"host": h.name})
                result = HostPatchResult(
                    h.name, run.run_id, dry_run, "aborted" if dry_run else "failed",
                    reason=aplog.safe(f"unexpected error: {type(e).__name__}: {e}; the state "
                                      f"of the host is unknown, check it"))
                result.finished_at = utcnow()
                if not dry_run:
                    try:
                        save_result(self.state, result)
                    except Exception:  # noqa: BLE001 - the state db itself may be the problem
                        log.exception("patch result not stored", extra={"host": h.name})
                return result
        finally:
            transport.close()

    def cleanup_snapshots(self, hosts: list[HostConfig], dry_run: bool = False,
                          now: datetime | None = None) -> list[str]:
        """Delete aptwarden's own snapshots older than snapshots.keep. A snapshot
        still needed for a manual rollback is kept."""
        keep = parse_duration(self.cfg.snapshots["keep"])
        now = now or datetime.now(UTC)
        notes = []
        for h in hosts:
            # Rolled-back snapshots still exist on the provider and age out too.
            snaps = self.state.snapshots(h.name, ("active", "rolled-back"))
            if not snaps:
                continue
            latest_patch = (self.state.patches(h.name, 1, skipped=False) or [{}])[0]
            needed = (latest_patch.get("status") in NEEDS_SNAPSHOT_STATUSES
                      and latest_patch.get("snapshot"))
            try:
                provider = self.provider(h)
                existing = set(provider.list())
            except SnapshotError as e:
                notes.append(f"{h.name}: snapshot cleanup skipped: {e}")
                continue
            for snap in snaps:
                ref = SnapshotRef(snap["provider"], snap["target"], snap["name"])
                if needed and latest_patch["snapshot"].get("name") == ref.name:
                    continue
                if ref.name not in existing:
                    self.state.set_snapshot_state(ref.provider, ref.target, ref.name, "gone")
                    continue
                age = (now - datetime.fromisoformat(snap["created_at"])).total_seconds()
                if age < keep:
                    continue
                if dry_run:
                    notes.append(f"{h.name}: would delete snapshot {ref.name}")
                    continue
                try:
                    provider.delete(ref)
                    self.state.set_snapshot_state(ref.provider, ref.target, ref.name, "deleted")
                    notes.append(f"{h.name}: deleted snapshot {ref.name}")
                except SnapshotError as e:
                    notes.append(f"{h.name}: could not delete snapshot {ref.name}: {e}")
        return notes


class _PatchLock:
    """Only one patch run at a time (the timer and a manual run must not overlap). Manual
    rollbacks and snapshot cleanups take it too, so they never touch a host or snapshot a
    patch run is working on."""

    def __init__(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = open(path, "w")  # noqa: SIM115 - held for the lifetime of the run
        try:
            fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fh.close()
            raise RuntimeError("the patch lock is held by another patch run, rollback or "
                               "snapshot cleanup") from None

    def release(self) -> None:
        fcntl.flock(self.fh, fcntl.LOCK_UN)
        self.fh.close()
