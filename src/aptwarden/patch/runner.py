"""The patch pipeline for one host.

plan -> preflight -> simulate -> snapshot -> apply -> restart/reboot ->
healthcheck -> done, or rollback (auto) / alert (manual).

Nothing changes on the host before the snapshot exists, except refreshed
package lists. Every step that runs as root goes through aptwarden-helper.
"""

from __future__ import annotations

import contextlib
import logging
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field

from aptwarden import docker, health
from aptwarden.config import HostConfig, parse_duration
from aptwarden.definitions import Definition
from aptwarden.inventory import (
    DPKG_FORMAT,
    PACKAGE_NAME,
    PACKAGE_VERSION,
    InventoryError,
    parse_dpkg_query,
    parse_os_release,
    unreadable_note,
    unreadable_sources,
)
from aptwarden.log import safe
from aptwarden.models import Finding, HostInventory
from aptwarden.patch import apt, planner
from aptwarden.snapshot import (
    NoSnapshots,
    SnapshotError,
    SnapshotProvider,
    SnapshotRef,
    identity_problem,
    snapshot_name,
)
from aptwarden.state import State, utcnow
from aptwarden.transport import Transport, TransportError

log = logging.getLogger(__name__)

# The version `aptwarden helper show` installs. Hosts may run an older one: each
# feature only needs the version that introduced what it relies on (HELPER_FEATURES),
# so raising this does not force every host to update at once. Newer is accepted.
HELPER_VERSION = 5
# feature -> minimum helper version. patch: v2 binds install to its own simulation,
# v3 fixes the needrestart restart. pin: v4 adds the pin command. docker: v5 adds
# docker list.
HELPER_FEATURES = {"patch": 3, "pin": 4, "docker": 5}
_FEATURE_NAMES = {"patch": "patching", "pin": "enforce_block: pin",
                  "docker": "the Docker inventory"}
# The helper's exit status when it refuses a call. It only exits so before running apt, so
# nothing on the host changed.
HELPER_REFUSED = 2

# Statuses that need a human: they raise an immediate alert.
ALERT_STATUSES = frozenset({"rolled-back", "needs-manual-rollback", "failed", "rollback-failed"})
# The host is in a broken patched state: its snapshot is needed for a rollback.
NEEDS_SNAPSHOT_STATUSES = frozenset({"needs-manual-rollback", "failed", "rollback-failed"})
# Stages before anything on the host changes (package lists aside).
UNCHANGED_STAGES = frozenset({"plan", "preflight", "simulate", "pull", "preflight-health",
                              "snapshot"})
# Statuses after which the host was changed.
CHANGED_STATUSES = frozenset({"patched", "rolled-back", "needs-manual-rollback", "failed",
                              "rollback-failed"})


HELPER_HINT = "see README: Target hosts: helper and sudo"


def helper_version(out: str) -> int | None:
    """The version in the helper's ``version`` output, None if it is not one."""
    prefix, _, number = out.strip().partition(" ")
    if prefix == "aptwarden-helper" and number.isascii() and number.isdigit():
        return int(number)
    return None


def missing_helper_features(version: int) -> dict[str, int]:
    """{feature: minimum version} for the features this helper version lacks."""
    return {f: need for f, need in HELPER_FEATURES.items() if version < need}


def explain_helper_failure(r, helper: str, feature: str = "patch") -> str | None:
    """None if ``sudo -n <helper> version`` worked and the helper is recent enough
    for ``feature`` (a key of HELPER_FEATURES), else what is wrong."""
    out = r.stdout.strip()
    need = HELPER_FEATURES[feature]
    version = helper_version(out)
    if version is not None and version >= need:
        return None
    raw = (r.stderr or r.stdout).strip()
    if out.startswith("aptwarden-helper "):
        return (f"outdated helper ({out}; {_FEATURE_NAMES[feature]} needs version {need} "
                f"or newer): update it to version {HELPER_VERSION}; {HELPER_HINT}")
    if "'sudo': No such file" in raw or "‘sudo’: No such file" in raw or (
            "sudo" in raw and "not found" in raw and helper not in raw):
        reason = "sudo is not installed on the host"
    elif helper in raw and ("not found" in raw or "No such file" in raw):
        reason = f"the helper is not installed at {helper}"
    elif "password is required" in raw or "not allowed" in raw or "sudoers" in raw:
        reason = ("no sudo rule for the helper: /etc/sudoers.d/aptwarden is missing, has a "
                  "wrong mode, or its file name contains a '.' (then sudo ignores it); "
                  f"or the helper is not at {helper}")
    else:
        return f"helper not usable via sudo ({raw or 'no output'}); {HELPER_HINT}"
    # keep the original message: the classification above is only a heuristic
    return f"{reason} (host said: {raw or out or 'no output'}); {HELPER_HINT}"


def guest_problem(t: Transport, provider: SnapshotProvider) -> str | None:
    """None if the provider's guest is the host behind ``t`` (or the provider cannot
    tell), else why not. A wrong VMID would otherwise snapshot one guest, patch
    another and, on a failure, roll back the first one."""
    guest = provider.identity()
    if guest is None:
        return None
    # /sys/class/net/lo always exists, so the glob matches
    out = t.run(["sh", "-c", "uname -n; cat /sys/class/net/*/address"], timeout=15)
    hostname, _, rest = out.check().stdout.partition("\n")
    macs = {line.strip().lower() for line in rest.splitlines()}
    return identity_problem(guest, hostname.strip(), macs)


def policy_skip_reason(findings: list[Finding], policy: dict) -> str:
    """Why nothing was selected although the host may have fixable findings."""
    from collections import Counter

    from aptwarden.models import FindingStatus

    fixable = [f for f in findings if f.status == FindingStatus.FIXABLE and f.fixed_version]
    if not fixable:
        return "no fixable vulnerabilities"
    restricted = sum(1 for f in fixable if f.action == "report")
    counts = Counter(str(f.severity) for f in fixable if f.action != "report")
    allowed = ", ".join(policy["auto_patch_severities"]) + (
        " + KEV" if policy["auto_patch_kev"] else "")
    parts = [f"{n} {sev}" for sev, n in sorted(counts.items())]
    if restricted:
        parts.append(f"{restricted} restricted to report by a definition")
    return (f"{len(fixable)} fixable, none allowed by policy (auto-patch: {allowed}): "
            + ", ".join(parts))


class PatchAbort(Exception):
    """Stop before anything was changed."""

    def __init__(self, message: str):
        super().__init__(safe(message, keep_newlines=True))  # may contain the host's stderr


@dataclass
class HostPatchResult:
    host: str
    run_id: str
    dry_run: bool = False
    status: str = "pending"
    stage: str = "plan"
    reason: str = ""
    items: list[dict] = field(default_factory=list)
    skipped_items: list[dict] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    snapshot: dict | None = None  # SnapshotRef as dict
    restarted: list[str] = field(default_factory=list)
    rebooted: bool = False
    health_before: list[str] = field(default_factory=list)
    health_after: list[str] = field(default_factory=list)
    # healthchecks still fail after a rollback: rolled back, but the host is not well
    unhealthy_after_rollback: bool = False
    notes: list[str] = field(default_factory=list)
    repeated: bool = False  # same status and reason as the host's previous patch run
    started_at: str = field(default_factory=utcnow)
    finished_at: str = ""
    scope: str = "security"  # policy.patch_scope: security | release
    # Docker updates (docker.update): UpdateTarget.to_dict() of what is updated or skipped
    docker_items: list[dict] = field(default_factory=list)
    docker_skipped: list[dict] = field(default_factory=list)
    packages_changed: bool = False  # the install ran and was verified
    docker_changed: bool = False  # containers were (or may have been) recreated

    @property
    def alert(self) -> bool:
        return self.status in ALERT_STATUSES

    def to_dict(self) -> dict:
        return asdict(self)


def save_result(state: State, result: HostPatchResult) -> None:
    """Store a patch result in the history. ``repeated`` compares with the host's
    last run that actually ran: a skip in between does not make an abort new."""
    previous = state.patches(result.host, 1, skipped=result.status == "skipped")
    result.repeated = bool(previous) and previous[0]["status"] == result.status \
        and previous[0]["reason"] == result.reason
    state.save_patch(result.run_id, result.host, result.status, result.started_at,
                     result.to_dict())


class PatchRunner:
    def __init__(self, state: State, definitions: list[Definition], *,
                 sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.monotonic):
        self.state = state
        self.definitions = definitions
        self.sleep = sleep
        self.clock = clock

    # --- helpers -------------------------------------------------------------

    def _helper(self, t: Transport, host: HostConfig, *args: str, timeout: float = 1800):
        return t.run(["sudo", "-n", host.ssh.helper, *args], timeout=timeout)

    def _marker(self, t: Transport) -> str:
        """Changes on every (re)boot, also for LXC containers sharing the host
        kernel: kernel boot id plus the start time of PID 1."""
        r = t.run(["cat", "/proc/sys/kernel/random/boot_id", "/proc/1/stat"], timeout=15)
        boot_id, _, stat = r.check().stdout.partition("\n")
        fields = stat.rpartition(")")[2].split() if ")" in stat else []
        start = fields[19] if len(fields) > 19 else ""
        return f"{boot_id.strip()}/{start}"

    def _wait_back(self, t: Transport, old_marker: str, timeout: float = 900) -> bool:
        t.close()  # the multiplexed connection died with the old system
        deadline = self.clock() + timeout
        self.sleep(5)
        while self.clock() < deadline:
            try:
                if self._marker(t) != old_marker:
                    return True
            except TransportError:
                pass
            t.close()
            self.sleep(5)
        return False

    def _health(self, t: Transport, host: HostConfig) -> list[health.CheckResult]:
        h = host.health
        return health.wait_healthy(host.healthchecks, t, grace=parse_duration(h["grace"]),
                                   retries=h["retries"], interval=parse_duration(h["interval"]),
                                   starting=parse_duration(h.get("starting", "0s")),
                                   sleep=self.sleep)

    # --- pipeline --------------------------------------------------------------

    def run(self, host: HostConfig, inv: HostInventory, findings: list[Finding], run_id: str,
            transport: Transport, provider: SnapshotProvider, dry_run: bool = False
            ) -> HostPatchResult:
        result = HostPatchResult(host.name, run_id, dry_run)
        try:
            self._run(result, host, inv, findings, transport, provider)
        except PatchAbort as e:
            result.status, result.reason = "aborted", str(e)
        except (TransportError, SnapshotError) as e:
            self._failure(result, host, transport, provider, f"{result.stage}: {e}")
        except Exception as e:  # noqa: BLE001 - see below
            # A bug or an answer nobody expected. After the snapshot the host may be
            # half patched, so this must end like any other failure (rollback or alert)
            # and be stored; propagating would skip both and stop the whole run.
            log.exception("patch crashed", extra={"host": host.name, "stage": result.stage})
            self._failure(result, host, transport, provider,
                          safe(f"{result.stage}: unexpected error: {type(e).__name__}: {e}"))
        result.finished_at = utcnow()
        log.log(logging.ERROR if result.alert else logging.INFO, "patch result",
                extra={"host": host.name, "status": result.status, "stage": result.stage,
                       "reason": result.reason})
        if not dry_run:
            save_result(self.state, result)
        return result

    def _run(self, result: HostPatchResult, host: HostConfig, inv: HostInventory,
             findings: list[Finding], t: Transport, provider: SnapshotProvider) -> None:
        policy = host.policy
        release = policy.get("patch_scope", "security") == "release"
        result.scope = "release" if release else "security"
        items: list[planner.PlanItem] = []
        if release:
            if policy.get("severity_override"):
                result.notes.append("severity override ignored: patch_scope release installs "
                                    "every pending update of the release")
        else:
            if policy.get("severity_override"):
                result.notes.append("manual severity override: auto-patch "
                                    + ", ".join(policy["auto_patch_severities"]))
            items = planner.group(planner.select(findings, policy))
        planned = self._docker_planned(result, host, inv)
        apt_wanted = release or bool(items)
        if not apt_wanted and not planned:
            result.status = "nothing-to-do"
            result.reason = policy_skip_reason(findings, policy)
            return

        result.stage = "preflight"
        r = self._helper(t, host, "version", timeout=30)
        for feature in ("patch", "docker") if planned else ("patch",):
            if problem := explain_helper_failure(r, host.ssh.helper, feature):
                raise PatchAbort(problem)
        if not result.dry_run and not host.healthchecks:
            raise PatchAbort("no healthchecks configured; auto-patching requires them")
        snapshots = not isinstance(provider, NoSnapshots)
        if release and not snapshots:
            raise PatchAbort("patch_scope release needs a snapshot provider "
                             "(allow_without_snapshot does not apply to it)")
        # Docker updates alone can go back to the previous images without a snapshot
        if apt_wanted and not snapshots and not policy["allow_without_snapshot"]:
            raise PatchAbort("no snapshot provider; set policy.allow_without_snapshot to patch "
                             "without a safety net")
        if release and inv.os_id not in ("debian", "ubuntu"):
            raise PatchAbort(f"patch_scope release supports Debian and Ubuntu themselves, not "
                             f"{inv.os_id or 'this distribution'}: its own repositories are "
                             "not known")
        if snapshots and (problems := provider.check()):
            raise PatchAbort("; ".join(problems))
        if snapshots and (problem := guest_problem(t, provider)):
            raise PatchAbort(problem)

        result.stage = "plan"
        docker_targets = self._plan_docker(result, host, t, planned) if planned else []
        if not apt_wanted:
            self._docker_only(result, host, inv, t, provider, docker_targets, snapshots)
            return
        self._helper(t, host, "update", timeout=600).check()
        # Everything below reads apt's view without root. If apt cannot read a sources
        # file it only warns and offers nothing from it, which would look like "no
        # updates" (or "nothing newer").
        policy_out = t.run(["apt-cache", "policy"]).check()
        if unreadable := unreadable_sources(policy_out.stderr + "\n" + policy_out.stdout):
            raise PatchAbort(unreadable_note(unreadable))
        if release:
            items, approved_new = self._plan_release(
                result, inv, findings, t, apt.parse_package_files(policy_out.stdout))
        else:
            self._plan_security(items, inv, t)
            approved_new = tuple(policy["allow_new_packages"])
        active = [i for i in items if not i.skipped]
        result.items = [i.to_dict() for i in active]
        result.skipped_items = [i.to_dict() for i in items if i.skipped]
        if not active:
            reason = ("; ".join(f"{i.source_package}: {i.skipped}" for i in items)
                      or f"no pending updates in {inv.codename}")
            if docker_targets:
                result.notes.append(f"packages: {reason}")
                self._docker_only(result, host, inv, t, provider, docker_targets, snapshots)
                return
            result.status = "nothing-to-do"
            result.reason = reason
            return
        targets = {b: v for i in active for b, v in i.targets.items()
                   if not release or apt.base_name(b) not in approved_new}
        count = len(targets) + (len(approved_new) if release else 0)
        if count > planner.HELPER_MAX_PACKAGES:
            raise PatchAbort(f"{count} packages are more than the helper takes in one run "
                             f"({planner.HELPER_MAX_PACKAGES}); upgrade this host once by hand")

        result.stage = "simulate"
        args = [f"{b}={v}" for b, v in sorted(targets.items())]
        if release:  # named too, so the helper accepts them as part of the transaction
            args += [f"{b}={v}" for b, v in sorted(approved_new.items())]
        sim_out = self._helper(t, host, "simulate", *args, timeout=600)
        sim = apt.parse_simulation(sim_out.stdout + "\n" + sim_out.stderr)
        if sim_out.returncode != 0 and not sim.errors:
            sim.errors.append((sim_out.stderr or sim_out.stdout).strip()[-500:] or "apt failed")
        planned = {apt.base_name(b): v for b, v in targets.items()}
        result.problems = apt.check_simulation(
            sim, planned,
            # the release plan already is every upgrade apt offers from the release
            allow_extra_upgrades=policy["allow_extra_upgrades"] and not release,
            allow_new_packages=approved_new)
        for name, (old, new) in sim.upgrades.items():
            if name not in planned:
                result.notes.append(f"dependency upgrade {name} {old} -> {new}")
        if result.problems:
            raise PatchAbort("simulation: " + "; ".join(result.problems))
        # The helper installs only what it is given explicitly, so the extra upgrades and new
        # packages the policy allowed are named with the version from the simulation.
        install_args = list(dict.fromkeys(args + apt.allowed_extras(sim, planned)))

        if result.dry_run:
            result.health_before = [str(c) for c in health.run_all(host.healthchecks, t)]
            if not host.healthchecks:
                result.notes.append("no healthchecks configured: a real run would abort")
            result.status = "dry-run"
            result.reason = (f"would upgrade {len(targets)} packages" + self._scope_note(result)
                             + self._docker_note(docker_targets, "would update"))
            return
        docker_targets = self._docker_pull(result, host, t, docker_targets)

        result.stage = "preflight-health"
        before = health.run_all(host.healthchecks, t)
        result.health_before = [str(c) for c in before]
        if not all(c.ok for c in before):
            raise PatchAbort("healthchecks fail before patching: "
                             + "; ".join(str(c) for c in before if not c.ok))
        # compared with the packages after the install, see _verify
        packages_before = self._installed(t)
        release_before = self._os_release(t)

        ref = None
        if snapshots:
            result.stage = "snapshot"
            name = snapshot_name(result.run_id)
            what = (f"release updates ({len(install_args)} packages)" if release
                    else ", ".join(i.source_package for i in active))
            ref = provider.create(name, f"aptwarden {result.run_id}: " + what[:200])
            self.state.add_snapshot(ref.provider, ref.target, ref.name, host.name, result.run_id)
            result.snapshot = asdict(ref)

        result.stage = "apply"
        out = self._helper(t, host, "install", *install_args, timeout=3600)
        if out.returncode == HELPER_REFUSED:
            # e.g. the package lists changed since the simulation; the snapshot is unused
            raise PatchAbort("helper refused the install, nothing changed: "
                             + (out.stderr or out.stdout).strip()[-800:])
        if out.returncode != 0:
            raise TransportError("apt-get install failed: "
                                 + (out.stderr or out.stdout).strip()[-800:])
        self._verify(t, targets, install_args, packages_before, inv.arch)
        self._verify_release(t, release_before)
        result.packages_changed = True

        self._docker_apply(result, host, t, docker_targets)

        result.stage = "restart"
        self._restart(result, host, t)

        result.stage = "healthcheck"
        after = self._health(t, host)
        result.health_after = [str(c) for c in after]
        if all(c.ok for c in after):
            result.status = "patched"
            result.reason = (f"upgraded {len(targets)} packages" + self._scope_note(result)
                             + self._docker_note(docker_targets, "updated"))
            return
        failed = "; ".join(str(c) for c in after if not c.ok)
        self._after_failure(result, host, t, provider, ref, f"healthchecks failed: {failed}")

    # --- Docker ------------------------------------------------------------------

    def _docker_planned(self, result: HostPatchResult, host: HostConfig,
                        inv: HostInventory) -> list[docker.UpdateTarget]:
        """Containers with a newer image for their tag, if the host updates Docker. An
        image whose update was rolled back is not tried again: only a newer one is."""
        if not host.docker.get("update") or inv.docker is None or inv.docker.error:
            return []
        failed = self._failed_images(host.name)
        planned = []
        for target in docker.plan_updates(inv.docker):
            keys = {c.name: (target.kind, target.name, c.service, c.image, c.latest_digest)
                    for c in target.containers}
            blocked = [c for c in target.containers if keys[c.name] in failed]
            for c in blocked:
                result.notes.append(
                    f"{c.label}: not trying {c.image} ({(c.latest_digest or '')[:19]}…) again, "
                    f"its update failed on {failed[keys[c.name]]}; waiting for a newer image")
            target.containers = [c for c in target.containers if c not in blocked]
            if target.containers:
                planned.append(target)
        return planned

    def _failed_images(self, host: str) -> dict[tuple, str]:
        """{(kind, project or container, service, image reference, digest): date} of
        Docker updates that failed in runs that
        only updated containers (in a run that also installed packages the image may not
        be what broke)."""
        failed: dict[tuple, str] = {}
        # every failed run, however old: the history of runs that went fine may be long
        for p in self.state.patches_with_status(host, ALERT_STATUSES):
            if not p.get("docker_changed") \
                    or p.get("packages_changed") or p.get("items"):
                continue
            for item in p.get("docker_items", []):
                for c in item.get("containers", []):
                    if c.get("latest_digest"):
                        key = (item.get("kind"), item.get("name"), c.get("service", ""),
                               c.get("image", ""), c["latest_digest"])
                        failed.setdefault(key, (p.get("started_at") or "")[:10])
        return failed

    def _plan_docker(self, result: HostPatchResult, host: HostConfig, t: Transport,
                     planned: list[docker.UpdateTarget]) -> list[docker.UpdateTarget]:
        """What the host's own allowlist allows of the planned updates."""
        r = self._helper(t, host, "docker", "targets", timeout=60)
        if not r.ok:
            raise PatchAbort("helper docker targets failed: "
                             + ((r.stderr or r.stdout).strip()[-300:] or "no output"))
        try:
            allowed = docker.parse_targets(r.stdout)
        except docker.DockerListError as e:
            raise PatchAbort(str(e)) from None
        result.notes += [f"{docker.TARGETS_FILE}: {p}" for p in allowed.problems]
        docker.allow(planned, allowed)
        for target in planned:
            if target.kind != "container" or target.skipped:
                continue
            if target.containers[0].state != "running":
                target.skipped = f"not running ({target.containers[0].state})"
                continue
            # what the helper would refuse to recreate (--rm, shared namespaces, ...),
            # asked now: refused after the snapshot, it would cost a rollback
            r = self._helper(t, host, "docker", "check", "container", target.name, timeout=120)
            if not r.ok:
                target.skipped = ((r.stderr or r.stdout).strip().removeprefix(
                    "aptwarden-helper: ")[-300:] or f"helper docker check exited {r.returncode}")
        active = [x for x in planned if not x.skipped]
        result.docker_items = [x.to_dict() for x in active]
        result.docker_skipped = [x.to_dict() for x in planned if x.skipped]
        if result.docker_skipped:
            result.notes.append("containers not updated: " + "; ".join(
                f"{x['label']}: {x['skipped']}" for x in result.docker_skipped))
        return active

    @staticmethod
    def _docker_note(targets: list[docker.UpdateTarget], verb: str) -> str:
        return f"; {verb} {', '.join(x.label for x in targets)}" if targets else ""

    def _docker_pull(self, result: HostPatchResult, host: HostConfig, t: Transport,
                     targets: list[docker.UpdateTarget]) -> list[docker.UpdateTarget]:
        """Pull the new images. The running containers stay as they are. Returns the
        targets that still need an update: a registry may publish a new digest for the
        same image (a new index of a multi-platform image, e.g. another platform added),
        which the pull only adds to the image the container already runs."""
        if not targets:
            return []
        result.stage = "pull"
        for x in targets:
            what = x.services if x.kind == "compose" else []
            r = self._helper(t, host, "docker", "pull", x.kind, x.name, *what, timeout=1800)
            if not r.ok:
                raise PatchAbort(f"docker pull {x.name} failed, nothing changed: "
                                 + ((r.stderr or r.stdout).strip()[-500:] or "no output"))
        inv = docker.collect(t, host.ssh.helper)
        if inv.error:
            raise PatchAbort(f"containers after the pull unknown, nothing changed: {inv.error}")
        remaining, notes = docker.drop_current(targets, inv)
        result.notes += notes
        result.docker_items = [x.to_dict() for x in remaining]
        return remaining

    def _docker_apply(self, result: HostPatchResult, host: HostConfig, t: Transport,
                      targets: list[docker.UpdateTarget]) -> None:
        """Recreate the containers with the pulled images and check that they run them."""
        if not targets:
            return
        result.stage = "docker"
        items = {(i["kind"], i["name"]): i for i in result.docker_items}
        for x in targets:
            item = items[(x.kind, x.name)]
            # changed until the helper says otherwise: a lost connection may come after
            # the container was recreated
            item["applied"] = True
            result.docker_changed = True
            if x.kind == "compose":
                r = self._helper(t, host, "docker", "up", "compose", x.name, *x.services,
                                 timeout=1800)
            else:
                # the old container is kept as NAME.aptw-RUN for a revert
                r = self._helper(t, host, "docker", "up", "container", x.name, result.run_id,
                                 timeout=1800)
                # exit 2: refused, or the helper put the old container back itself
                item["applied"] = r.ok or r.returncode != HELPER_REFUSED
            if r.ok:
                continue
            error = (r.stderr or r.stdout).strip()[-500:] or "no output"
            if not result.packages_changed \
                    and not any(i.get("applied") for i in result.docker_items):
                # nothing on the host changed: no rollback, no alert
                result.docker_changed = False
                raise PatchAbort(f"docker update of {x.label} refused, nothing changed: "
                                 + error)
            raise TransportError(f"docker update of {x.label} failed: " + error)
        inv = docker.collect(t, host.ssh.helper)
        if inv.error:
            raise TransportError(f"containers after the update unknown: {inv.error}")
        problems, notes = docker.verify_updated(targets, inv)
        result.notes += notes
        if problems:
            raise TransportError("docker update: " + "; ".join(problems))

    def _docker_only(self, result: HostPatchResult, host: HostConfig, inv: HostInventory,
                     t: Transport, provider: SnapshotProvider,
                     targets: list[docker.UpdateTarget], snapshots: bool) -> None:
        """The pipeline when only containers are updated."""
        if not targets:
            result.status = "nothing-to-do"
            result.reason = ("; ".join(f"{x['label']}: {x['skipped']}"
                                       for x in result.docker_skipped)
                             or "no container may be updated")
            return
        if result.dry_run:
            result.health_before = [str(c) for c in health.run_all(host.healthchecks, t)]
            if not host.healthchecks:
                result.notes.append("no healthchecks configured: a real run would abort")
            result.status = "dry-run"
            result.reason = self._docker_note(targets, "would update")[2:]
            return
        targets = self._docker_pull(result, host, t, targets)
        if not targets:
            result.status = "nothing-to-do"
            result.reason = "the containers already run the newest images"
            return
        result.stage = "preflight-health"
        before = health.run_all(host.healthchecks, t)
        result.health_before = [str(c) for c in before]
        if not all(c.ok for c in before):
            raise PatchAbort("healthchecks fail before patching: "
                             + "; ".join(str(c) for c in before if not c.ok))
        ref = None
        if snapshots:
            result.stage = "snapshot"
            name = snapshot_name(result.run_id)
            what = "docker: " + ", ".join(x.label for x in targets)
            ref = provider.create(name, f"aptwarden {result.run_id}: " + what[:200])
            self.state.add_snapshot(ref.provider, ref.target, ref.name, host.name, result.run_id)
            result.snapshot = asdict(ref)
        self._docker_apply(result, host, t, targets)
        result.stage = "healthcheck"
        after = self._health(t, host)
        result.health_after = [str(c) for c in after]
        if all(c.ok for c in after):
            result.status = "patched"
            result.reason = self._docker_note(targets, "updated")[2:]
            return
        failed = "; ".join(str(c) for c in after if not c.ok)
        self._after_failure(result, host, t, provider, ref, f"healthchecks failed: {failed}")

    def _docker_revert(self, result: HostPatchResult, host: HostConfig, t: Transport) -> str:
        """Without a snapshot: recreate the updated containers with their previous
        images. Returns what went wrong, "" if every revert worked. Data the new images
        changed in volumes stays changed."""
        errors = []
        for item in result.docker_items:
            if item["kind"] == "compose":
                args = sorted({f"{c['service']}={c['image_id']}" for c in item["containers"]})
            elif item.get("applied"):
                args = [result.run_id]  # puts NAME.aptw-RUN back
            else:
                continue
            try:
                r = self._helper(t, host, "docker", "revert", item["kind"], item["name"], *args,
                                 timeout=1800)
            except TransportError as e:
                errors.append(f"{item['name']}: {e}")
                continue
            if not r.ok:
                errors.append(f"{item['name']}: "
                              + ((r.stderr or r.stdout).strip()[-300:] or "no output"))
        return "; ".join(errors)

    @staticmethod
    def _scope_note(result: HostPatchResult) -> str:
        if result.scope != "release":
            return ""
        held = len(result.skipped_items)
        return " (release updates" + (f", {held} held back" if held else "") + ")"

    def _plan_security(self, items: list[planner.PlanItem], inv: HostInventory,
                       t: Transport) -> None:
        """Resolve the vulnerability plan against the host's apt candidates."""
        binaries = sorted({b for i in items for b in i.binaries})
        candidates = apt.parse_policy(t.run(["apt-cache", "policy", *binaries]).check().stdout)
        installed = {p.name: p.version for p in inv.packages}
        specs = [f"{apt.base_name(b)}={c}" for b, c in candidates.items() if c]
        sources = planner.parse_show(
            t.run(["apt-cache", "show", "--no-all-versions", *specs]).stdout) if specs else {}
        for item in items:
            planner.resolve(item, candidates, installed, sources, self.definitions,
                            inv.codename, distro=inv.distro)

    def _plan_release(self, result: HostPatchResult, inv: HostInventory,
                      findings: list[Finding], t: Transport,
                      files: dict[str, dict[str, str]]
                      ) -> tuple[list[planner.PlanItem], dict[str, str]]:
        """Every pending update of the host's own release, and the new packages they
        need ({name: version}). All of it is read without privileges: apt's own
        upgrade simulation (it keeps held and pinned packages and Ubuntu's phased
        updates back, and never removes anything), then where each version comes from.
        ``files`` is the Release data of the package files (``apt-cache policy``)."""
        # Without the release's own repositories "nothing to do" would be a false all-clear
        # (sources missing, or their lists never downloaded): refuse instead.
        if not any(apt.own_release(f, inv.distro, inv.codename) for f in files.values()):
            raise PatchAbort(f"apt sees no repository of {inv.codename} itself on the host "
                             "(sources missing, or their package lists never downloaded)")
        # --no-install-recommends like the helper, so the plan is what it would install
        out = t.run(["apt-get", "-s", "-q", "--with-new-pkgs", "--no-install-recommends",
                     "upgrade"], timeout=600)
        upgrade = apt.parse_simulation(out.stdout + "\n" + out.stderr, keep_arch=True)
        if out.returncode != 0 or upgrade.errors or upgrade.removals:
            reason = "; ".join(upgrade.errors + [f"would remove {r}" for r in upgrade.removals])
            raise PatchAbort("apt upgrade simulation failed: "
                             + (reason or (out.stderr or out.stdout).strip()[-500:]
                                or f"exit status {out.returncode}"))
        names = list(upgrade.upgrades) + list(upgrade.new)
        for name in names:  # the host may lie: only what dpkg itself would accept
            version = upgrade.upgrades[name][1] if name in upgrade.upgrades \
                else upgrade.new[name]
            if not (PACKAGE_NAME.fullmatch(name) and PACKAGE_VERSION.fullmatch(version)):
                raise PatchAbort(f"invalid package in apt's upgrade simulation: {name} {version}")
        if upgrade.kept_back:
            result.notes.append("kept back by apt (held, pinned, phased or needs a removal): "
                                + ", ".join(upgrade.kept_back))
        if not names:
            return [], {}
        table = apt.parse_version_table(
            t.run(["apt-cache", "policy", *sorted(names)]).check().stdout)
        specs = [f"{n}={v}" for n, (_, v) in upgrade.upgrades.items()]
        specs += [f"{n}={v}" for n, v in upgrade.new.items()]
        sources = planner.parse_show(
            t.run(["apt-cache", "show", "--no-all-versions", *sorted(specs)]).stdout)
        installed = {p.name: (p.source, p.source_version) for p in inv.packages}
        items = planner.release_items(upgrade, table, files, sources, installed, findings,
                                      self.definitions, inv.codename, distro=inv.distro)
        approved_new = {n: v for n, v in upgrade.new.items()
                        if any(n in i.targets for i in items if not i.skipped)}
        return items, approved_new

    def _os_release(self, t: Transport) -> tuple[str, str]:
        """ID and VERSION_CODENAME of the host, to see that a patch did not change them."""
        osr = parse_os_release(t.run(["cat", "/etc/os-release"]).check().stdout)
        return osr.get("ID", ""), osr.get("VERSION_CODENAME", "")

    def _verify_release(self, t: Transport, before: tuple[str, str]) -> None:
        """The host is still the same distribution and release. aptwarden only installs
        versions from the host's own release, so this is a last guard: a base-files
        from another release would change it."""
        after = self._os_release(t)
        if after != before:
            raise TransportError(f"the install changed the release: {'/'.join(before)} -> "
                                 f"{'/'.join(after)}")

    def manual_rollback(self, host: HostConfig, t: Transport, provider: SnapshotProvider,
                        ref: SnapshotRef, run_id: str) -> HostPatchResult:
        result = HostPatchResult(host.name, run_id, stage="rollback", snapshot=asdict(ref),
                                 reason=f"manual rollback to {ref.name}")
        try:
            marker = self._marker(t)
        except Exception:  # noqa: BLE001 - host unreachable or odd output: any marker will do
            marker = ""
        try:
            provider.rollback(ref)
            self.state.set_snapshot_state(ref.provider, ref.target, ref.name, "rolled-back")
            if not self._wait_back(t, marker):
                raise TransportError("host not reachable after rollback")
            if host.healthchecks:
                self._health_after_rollback(result, t, host)
            result.status = "rolled-back"
        except (TransportError, SnapshotError) as e:
            result.status = "rollback-failed"
            result.reason += f": {e}"
        except Exception as e:  # noqa: BLE001 - the result must still be stored
            log.exception("rollback crashed", extra={"host": host.name})
            result.status = "rollback-failed"
            result.reason += safe(f": unexpected error: {type(e).__name__}: {e}")
        result.finished_at = utcnow()
        self.state.save_patch(run_id, host.name, result.status, result.started_at,
                              result.to_dict())
        return result

    def _revert_without_snapshot(self, result: HostPatchResult, host: HostConfig,
                                 t: Transport) -> None:
        """Docker updates went wrong and there is no snapshot: go back to the previous
        images. Installed packages cannot be rolled back this way."""
        if host.policy["rollback"] != "auto":
            result.status = "failed"
            result.reason += " (no snapshot; containers not reverted, rollback: manual)"
            return
        result.stage = "rollback"
        try:
            error = self._docker_revert(result, host, t)
        except Exception as e:  # noqa: BLE001 - must end in a stored status and an alert
            log.exception("docker revert crashed", extra={"host": host.name})
            error = safe(f"unexpected error: {type(e).__name__}: {e}")
        if error:
            result.status = "rollback-failed"
            result.reason += f"; reverting the containers failed: {error}"
            return
        self._health_after_rollback(result, t, host)
        result.reason += "; containers reverted to their previous images (volumes keep " \
                         "their changes)"
        if result.packages_changed:
            result.status = "failed"
            result.reason += "; packages not rolled back (no snapshot)"
        else:
            result.status = "rolled-back"

    def _health_after_rollback(self, result: HostPatchResult, t: Transport,
                               host: HostConfig) -> None:
        after = self._health(t, host)
        result.health_after = [str(c) for c in after]
        if not all(c.ok for c in after):
            result.unhealthy_after_rollback = True
            result.reason += "; healthchecks still fail after rollback"

    def _installed(self, t: Transport) -> dict[str, str]:
        """{binary package: version} of the installed packages."""
        out = t.run(["dpkg-query", "-W", f"-f={DPKG_FORMAT}"]).check().stdout
        try:
            return {p.name: p.version for p in parse_dpkg_query(out)}
        except InventoryError as e:
            raise TransportError(str(e)) from e

    def _verify(self, t: Transport, targets: dict[str, str], install_args: list[str],
                before: dict[str, str], arch: str = "") -> None:
        """The targets have their versions, and nothing else changed but what the helper
        was given. The helper checks its own simulation right before installing, but
        apt runs again after it, without a lock in between: package lists or another
        apt run may have changed meanwhile. A change outside the plan is a failed
        install, which rolls back."""
        now = self._installed(t)

        def version(packages: dict[str, str], name: str) -> str | None:
            if name in packages:
                return packages[name]
            # apt names the native architecture without a qualifier, dpkg-query names
            # Multi-Arch: same packages with it (libssl3t64:amd64)
            if ":" not in name and arch and f"{name}:{arch}" in packages:
                return packages[f"{name}:{arch}"]
            return packages.get(apt.base_name(name))

        wrong = [f"{b} is {version(now, b) or 'missing'}, expected {v}"
                 for b, v in targets.items() if version(now, b) != v]
        if wrong:
            raise TransportError("versions after install differ: " + "; ".join(wrong))
        allowed = {apt.base_name(name): v
                   for name, _, v in (a.partition("=") for a in install_args)}
        unexpected = []
        for name in sorted(before.keys() | now.keys()):
            old, new = before.get(name), now.get(name)
            if old == new:
                continue
            if new is None:
                unexpected.append(f"{name} {old} removed")
            elif allowed.get(apt.base_name(name)) != new:
                unexpected.append(f"{name} {old or '(new)'} -> {new}")
        if unexpected:
            shown = "; ".join(unexpected[:10])
            more = f" and {len(unexpected) - 10} more" if len(unexpected) > 10 else ""
            raise TransportError(f"install changed packages outside the plan: {shown}{more}")

    def _restart(self, result: HostPatchResult, host: HostConfig, t: Transport) -> None:
        mode = host.policy["restart"]
        reboot_needed = t.run(["test", "-e", "/run/reboot-required"]).returncode == 0
        if mode != "off":
            r = self._helper(t, host, "needrestart", "restart" if mode == "auto" else "list",
                             timeout=900)
            if r.returncode == 3:
                result.notes.append("needrestart not installed: services were not restarted")
            elif r.returncode == 0:
                services, kernel = apt.parse_needrestart(r.stdout)
                reboot_needed = reboot_needed or kernel
                if mode == "auto":
                    # the helper lists the services again after needrestart restarted them
                    pending = apt.parse_pending_restarts(r.stdout)
                    result.restarted = [s for s in services if s not in pending]
                    if pending:
                        result.notes.append(
                            "services still need a restart (deferred by needrestart, or "
                            "the restart failed): " + ", ".join(pending))
                elif services:
                    result.notes.append("services need a restart: " + ", ".join(services))
            else:
                result.notes.append(f"needrestart failed: {(r.stderr or r.stdout).strip()}")
        if not reboot_needed:
            return
        if host.policy["reboot"] != "if-required":
            result.notes.append("reboot required, not allowed by policy")
            return
        marker = self._marker(t)
        with contextlib.suppress(TransportError):  # the connection may drop while rebooting
            self._helper(t, host, "reboot", timeout=60)
        if not self._wait_back(t, marker):
            raise TransportError("host did not come back after reboot")
        result.rebooted = True

    def _failure(self, result: HostPatchResult, host: HostConfig, t: Transport,
                 provider: SnapshotProvider, message: str) -> None:
        if result.snapshot is None and result.stage in UNCHANGED_STAGES:
            result.status, result.reason = "aborted", message
            return
        ref = SnapshotRef(**result.snapshot) if result.snapshot else None
        self._after_failure(result, host, t, provider, ref, message)

    def _after_failure(self, result: HostPatchResult, host: HostConfig, t: Transport,
                       provider: SnapshotProvider, ref: SnapshotRef | None,
                       message: str) -> None:
        result.reason = message
        if ref is None and result.docker_changed:
            self._revert_without_snapshot(result, host, t)
            return
        if ref is None:
            result.status = "failed"
            result.reason += " (no snapshot to roll back to)"
            return
        if host.policy["rollback"] != "auto":
            result.status = "needs-manual-rollback"
            result.reason += f" (run: aptwarden rollback --host {host.name})"
            return
        result.stage = "rollback"
        try:
            marker = self._marker(t)
        except Exception:  # noqa: BLE001 - host unreachable or odd output: any marker will do
            marker = ""
        try:
            provider.rollback(ref)
            self.state.set_snapshot_state(ref.provider, ref.target, ref.name, "rolled-back")
            if not self._wait_back(t, marker):
                raise TransportError("host not reachable after rollback")
            self._health_after_rollback(result, t, host)
            result.status = "rolled-back"
        except (TransportError, SnapshotError) as e:
            result.status = "rollback-failed"
            result.reason += f"; rollback failed: {e}"
        except Exception as e:  # noqa: BLE001 - must end in a stored status and an alert
            log.exception("rollback crashed", extra={"host": host.name})
            result.status = "rollback-failed"
            result.reason += safe(f"; rollback failed: unexpected error: "
                                  f"{type(e).__name__}: {e}")
