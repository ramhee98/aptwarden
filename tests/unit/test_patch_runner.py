from dataclasses import dataclass, field

import pytest

from aptwarden import config
from aptwarden.definitions import parse as parse_definition
from aptwarden.models import Finding, FindingStatus, HostInventory, Package, Severity
from aptwarden.patch.runner import HELPER_VERSION, PatchRunner
from aptwarden.snapshot import (
    GuestIdentity,
    NoSnapshots,
    SnapshotError,
    SnapshotProvider,
    SnapshotRef,
    identity_problem,
)
from aptwarden.state import State
from aptwarden.transport import CommandResult, Transport
from tests.unit.test_definitions import defn

HELPER = "/usr/local/lib/aptwarden/aptwarden-helper"


@dataclass
class Host:
    """A scripted Debian host."""

    installed: dict[str, str]
    candidates: dict[str, str]
    sources: dict[str, str]  # binary base name -> source package
    source_versions: dict[str, str] = field(default_factory=dict)  # candidate -> source version
    healthy: bool = True
    healthy_after_install: bool = True
    helper_ok: bool = True
    helper_version: int = HELPER_VERSION
    install_fails: bool = False
    install_refused: bool = False
    extra_sim: str = ""
    # what else the real install changes (name -> version, None: removed), e.g. because
    # the package lists changed after the helper's own simulation
    install_also: dict[str, str | None] = field(default_factory=dict)
    needrestart: str | None = "NEEDRESTART-SVC: ssh.service\n"
    pending: str = ""  # what the helper prints after "needrestart restart"
    reboot_required: bool = False
    boots: int = 0
    macs: tuple[str, ...] = ("00:00:00:00:00:00", "BC:24:11:00:00:01")  # lo, eth0
    calls: list[list[str]] = field(default_factory=list)
    codename: str = "trixie"
    codename_after_install: str | None = None  # the install changes os-release
    # patch_scope release: what apt's upgrade simulation adds and where versions come from
    new_packages: dict[str, str] = field(default_factory=dict)  # newly installed deps
    kept_back: list[str] = field(default_factory=list)
    upgrade_fails: str = ""  # stderr of a failing upgrade simulation
    # (package, version) -> package files offering it; default: trixie main
    origins: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    package_files: str = ""  # apt-cache policy without arguments; default: TRIXIE_FILES


MAIN = "http://deb.debian.org/debian trixie/main amd64 Packages"
SECURITY = "http://security.debian.org trixie-security/main amd64 Packages"
BACKPORTS = "http://deb.debian.org/debian trixie-backports/main amd64 Packages"
VENDOR = "https://download.example.com/linux/debian trixie/stable amd64 Packages"
TRIXIE_FILES = f"""Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 {SECURITY}
     release v=13,o=Debian,a=stable-security,n=trixie-security,l=Debian-Security,c=main,b=amd64
     origin security.debian.org
 500 {MAIN}
     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
 100 {BACKPORTS}
     release v=13-backports,o=Debian Backports,a=stable-backports,n=trixie-backports,l=Debian Backports,c=main,b=amd64
     origin deb.debian.org
 500 {VENDOR}
     release o=Example,a=trixie,n=trixie,l=Example,c=stable,b=amd64
     origin download.example.com
Pinned packages:
"""


class ScriptedTransport(Transport):
    def __init__(self, host: Host):
        super().__init__("web01")
        self.h = host

    def close(self):
        pass

    def run(self, argv, timeout=None):
        h = self.h
        h.calls.append(argv)

        def ok(out="", rc=0, err=""):
            return CommandResult(argv, rc, out, err)

        if argv[:3] == ["sudo", "-n", HELPER]:
            cmd, args = argv[3], argv[4:]
            if not h.helper_ok:
                return ok(rc=1, err="sudo: a password is required")
            if cmd == "version":
                return ok(f"aptwarden-helper {h.helper_version}\n")
            if cmd == "update":
                return ok()
            if cmd == "simulate":
                lines = []
                for a in args:
                    name, ver = a.split("=", 1)
                    base = name.split(":")[0]
                    key = name if name in h.installed else f"{name}:amd64"
                    old = f"[{h.installed[key]}] " if key in h.installed else ""
                    lines.append(f"Inst {base} {old}({ver} Debian-Security:13 [amd64])")
                return ok("\n".join(lines) + "\n" + h.extra_sim)
            if cmd == "install":
                if h.install_refused:
                    return ok(rc=2, err="aptwarden-helper: simulation would install libc6 "
                                        "2.41-12+deb13u4, which was not requested; nothing installed")
                if h.install_fails:
                    return ok(rc=100, err="E: Sub-process /usr/bin/dpkg returned an error code")
                for a in args:
                    name, ver = a.split("=", 1)
                    if name not in h.installed and f"{name}:amd64" in h.installed:
                        name = f"{name}:amd64"  # dpkg's name of a Multi-Arch: same package
                    h.installed[name] = ver
                if h.codename_after_install:
                    h.codename = h.codename_after_install
                for name, ver in h.install_also.items():
                    if ver is None:
                        h.installed.pop(name, None)
                    else:
                        h.installed[name] = ver
                if not h.healthy_after_install:
                    h.healthy = False
                return ok()
            if cmd == "needrestart":
                if h.needrestart is None:
                    return ok(rc=3)
                return ok(h.needrestart + (h.pending if args == ["restart"] else ""))
            if cmd == "reboot":
                h.boots += 1
                h.reboot_required = False
                return ok()
        if argv == ["apt-cache", "policy"]:
            return ok(h.package_files or TRIXIE_FILES)
        if argv[:2] == ["apt-cache", "policy"]:
            out = []
            for p in argv[2:]:
                inst = h.installed.get(p) or h.installed.get(f"{p}:amd64")
                cand = h.candidates.get(p) or h.candidates.get(f"{p}:amd64") \
                    or h.new_packages.get(p)
                out.append(f"{p}:\n  Installed: {inst or '(none)'}\n"
                           f"  Candidate: {cand or '(none)'}\n  Version table:\n")
                if cand and cand != inst:
                    out.append(f"     {cand} 500\n")
                    out += [f"        500 {f}\n" for f in h.origins.get((p, cand), [MAIN])]
                if inst:
                    out.append(f" *** {inst} 100\n        100 /var/lib/dpkg/status\n")
            return ok("".join(out))
        if argv[:2] == ["apt-get", "-s"]:
            assert argv == ["apt-get", "-s", "-q", "--with-new-pkgs", "--no-install-recommends",
                            "upgrade"]
            if h.upgrade_fails:
                return ok(rc=100, err=h.upgrade_fails)
            lines = ["NOTE: This is only a simulation!"]
            if h.kept_back:
                lines += ["The following packages have been kept back:",
                          "  " + " ".join(h.kept_back)]
            for name, cand in sorted(h.candidates.items()):
                base = name.split(":")[0]
                if base not in h.kept_back and h.installed.get(name) not in (None, cand):
                    lines.append(f"Inst {base} [{h.installed[name]}] ({cand} Debian:13.8/stable "
                                 "[amd64])")
            lines += [f"Inst {n} ({v} Debian:13.8/stable [amd64])"
                      for n, v in sorted(h.new_packages.items())]
            return ok("\n".join(lines) + "\n")
        if argv == ["cat", "/etc/os-release"]:
            return ok(f'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME={h.codename}\n')
        if argv[:2] == ["apt-cache", "show"]:
            out = []
            for spec in argv[3:]:
                name, ver = spec.split("=", 1)
                src_ver = h.source_versions.get(ver, ver)
                out.append(f"Package: {name}\nVersion: {ver}\n"
                           f"Source: {h.sources[name]} ({src_ver})\n")
            return ok("\n".join(out))
        if argv[:2] == ["dpkg-query", "-W"] and len(argv) == 3:
            return ok("".join(f"{p}\t{v}\t{h.sources.get(p.split(':')[0], p)}\t\tii \tamd64\n"
                              for p, v in h.installed.items()))
        if argv[:2] == ["test", "-e"]:
            return ok(rc=0 if h.reboot_required else 1)
        if argv[0] == "cat" and argv[1] == "/proc/sys/kernel/random/boot_id":
            fields = " ".join(["0"] * 19)
            return ok(f"boot-{h.boots}\n1 (systemd) S {fields} {1000 + h.boots}\n")
        if argv[:2] == ["systemctl", "is-active"]:
            return ok("active\n") if h.healthy else ok("failed\n", rc=3)
        if argv == ["sh", "-c", "uname -n; cat /sys/class/net/*/address"]:
            return ok("web01\n" + "".join(f"{m.lower()}\n" for m in h.macs))
        return ok(rc=127, err=f"unexpected command {argv}")


class FakeProvider(SnapshotProvider):
    name = "fake"

    def __init__(self, host: Host, problems=()):
        self.h = host
        self.problems = list(problems)
        self.snaps: dict[str, dict] = {}
        self.rolled_back: list[str] = []
        self.fail_rollback = False
        self.healthy_after_rollback = True
        self.guest = GuestIdentity("node/lxc/100", "web01", frozenset({"bc:24:11:00:00:01"}))

    def check(self):
        return self.problems

    def identity(self):
        return self.guest

    def create(self, name, description):
        self.snaps[name] = dict(self.h.installed)
        return SnapshotRef("fake", "node/lxc/100", name)

    def rollback(self, ref):
        if self.fail_rollback:
            raise SnapshotError("rollback task failed")
        self.h.installed = dict(self.snaps[ref.name])
        self.h.codename = "trixie"
        self.h.healthy = self.healthy_after_rollback
        self.h.boots += 1  # the container restarts
        self.rolled_back.append(ref.name)

    def delete(self, ref):
        self.snaps.pop(ref.name)

    def list(self):
        return list(self.snaps)


def host_config(policy=None, healthchecks=None, **host):
    data = {"hosts": [{"name": "web01", "policy": {"modes": ["patch"], **(policy or {})},
                       "healthchecks": [{"systemd": "ssh.service"}] if healthchecks is None
                       else healthchecks,
                       "health": {"grace": 0, "retries": 2, "interval": 0}, **host}]}
    return config.from_dict(data).hosts[0]


def openssl_host(**kw) -> Host:
    return Host(
        installed={"openssl": "3.5.1-1", "libssl3t64:amd64": "3.5.1-1"},
        candidates={"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1"},
        sources={"openssl": "openssl", "libssl3t64": "openssl"},
        **kw,
    )


def inventory(h: Host) -> HostInventory:
    pkgs = [Package(n, v, "amd64", h.sources[n.split(":")[0]], v, "ii ")
            for n, v in h.installed.items()]
    return HostInventory("web01", "debian", "13", "trixie", "13.1", "amd64", pkgs)


def finding(vid="CVE-2026-1", fixed="3.5.4-1", severity=Severity.CRITICAL, **kw) -> Finding:
    return Finding(vid, "openssl", "3.5.1-1", FindingStatus.FIXABLE, fixed_version=fixed,
                   binaries=["libssl3t64:amd64", "openssl"], severity=severity, **kw)


@pytest.fixture
def state(tmp_path):
    s = State(tmp_path / "state.db")
    yield s
    s.close()


_RUN = iter(range(1, 10_000))


def run(state, h, cfg=None, findings=None, provider=None, dry_run=False, definitions=(),
        run_id=None):
    cfg = cfg or host_config()
    run_id = run_id or f"20261022T020000Z-{next(_RUN):04x}"
    provider = provider if provider is not None else FakeProvider(h)
    runner = PatchRunner(state, list(definitions), sleep=lambda s: None)
    return runner.run(cfg, inventory(h), findings if findings is not None else [finding()],
                      run_id, ScriptedTransport(h), provider, dry_run), provider


def helper_calls(h, cmd):
    return [c for c in h.calls if c[:4] == ["sudo", "-n", HELPER, cmd]]


def test_dry_run_changes_nothing(state):
    h = openssl_host()
    result, provider = run(state, h, dry_run=True)
    assert result.status == "dry-run", result.reason
    assert result.items[0]["targets"] == {"libssl3t64:amd64": "3.5.7-1", "openssl": "3.5.7-1"}
    assert not helper_calls(h, "install") and not provider.snaps
    assert h.installed["openssl"] == "3.5.1-1"
    assert state.patches("web01") == []  # dry runs are not recorded


def test_successful_patch(state):
    h = openssl_host()
    result, provider = run(state, h, run_id="20261022T020000Z-abcd")
    assert result.status == "patched", result.reason
    assert h.installed == {"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1"}
    assert result.snapshot["name"] == "aptw_20261022T020000Z_abcd"
    assert list(provider.snaps) == ["aptw_20261022T020000Z_abcd"]
    assert result.restarted == ["ssh.service"]
    assert result.health_after == ["systemd ssh.service: ok"]
    assert state.snapshots("web01")[0]["name"] == "aptw_20261022T020000Z_abcd"
    assert state.patches("web01")[0]["status"] == "patched"
    # the snapshot is taken after the simulation, before the install
    order = [c[3] for c in h.calls if c[:3] == ["sudo", "-n", HELPER]]
    assert order.index("simulate") < order.index("install")


def test_failed_healthcheck_rolls_back(state):
    h = openssl_host(healthy_after_install=False)
    result, provider = run(state, h, run_id="20261022T020000Z-abcd")
    assert result.status == "rolled-back"
    assert "healthchecks failed" in result.reason
    assert h.installed["openssl"] == "3.5.1-1"
    assert provider.rolled_back == ["aptw_20261022T020000Z_abcd"]
    assert result.health_after == ["systemd ssh.service: ok"]
    assert state.snapshots("web01", state=None)[0]["state"] == "rolled-back"
    assert result.alert


def test_manual_rollback_policy(state):
    h = openssl_host(healthy_after_install=False)
    result, provider = run(state, h, cfg=host_config({"rollback": "manual"}))
    assert result.status == "needs-manual-rollback"
    assert "aptwarden rollback --host web01" in result.reason
    assert provider.rolled_back == [] and h.installed["openssl"] == "3.5.7-1"


def test_rollback_failure(state):
    h = openssl_host(healthy_after_install=False)
    provider = FakeProvider(h)
    provider.fail_rollback = True
    result, _ = run(state, h, provider=provider)
    assert result.status == "rollback-failed" and "rollback task failed" in result.reason


def test_healthchecks_failing_after_the_rollback(state):
    h = openssl_host(healthy_after_install=False)
    provider = FakeProvider(h)
    provider.healthy_after_rollback = False
    result, _ = run(state, h, provider=provider)
    assert result.status == "rolled-back" and result.alert  # the rollback itself worked
    assert result.unhealthy_after_rollback
    assert result.reason.endswith("; healthchecks still fail after rollback")
    assert result.health_after == ["systemd ssh.service: FAILED (failed)"]


def test_install_failure_rolls_back(state):
    h = openssl_host(install_fails=True)
    result, provider = run(state, h)
    assert result.status == "rolled-back"
    assert "apt-get install failed" in result.reason


def test_unplanned_change_by_the_install_rolls_back(state):
    """The helper's simulation and its install are two apt runs: what changes in
    between (package lists, another apt run) must not slip through."""
    h = openssl_host(install_also={"libc6": "2.41-12+deb13u4", "libgcc-s1": None})
    h.installed.update({"libc6": "2.41-12", "libgcc-s1": "14.2.0-19"})
    h.sources.update({"libc6": "glibc", "libgcc-s1": "gcc-14"})
    result, provider = run(state, h)
    assert result.status == "rolled-back" and result.stage == "rollback"
    assert result.reason == ("apply: install changed packages outside the plan: "
                             "libc6 2.41-12 -> 2.41-12+deb13u4; libgcc-s1 14.2.0-19 removed")
    assert h.installed["libc6"] == "2.41-12"  # rolled back


def test_unplanned_new_package_is_named(state):
    h = openssl_host(install_also={f"new{i}": "1.0-1" for i in range(12)})
    result, _ = run(state, h)
    assert result.status == "rolled-back"
    assert result.reason.endswith("new0 (new) -> 1.0-1; new1 (new) -> 1.0-1; "
                                  "new10 (new) -> 1.0-1; new11 (new) -> 1.0-1; "
                                  "new2 (new) -> 1.0-1; new3 (new) -> 1.0-1; "
                                  "new4 (new) -> 1.0-1; new5 (new) -> 1.0-1; "
                                  "new6 (new) -> 1.0-1; new7 (new) -> 1.0-1 and 2 more")


def test_helper_refusal_aborts_without_rollback(state):
    # the helper's own simulation differs from the central one (lists changed in between)
    h = openssl_host(install_refused=True)
    result, provider = run(state, h)
    assert result.status == "aborted" and result.stage == "apply" and not result.alert
    assert result.reason.startswith("helper refused the install, nothing changed: ")
    assert "would install libc6" in result.reason
    assert provider.rolled_back == [] and h.installed["openssl"] == "3.5.1-1"
    assert result.snapshot  # recorded, removed by the normal cleanup


def test_simulation_problems_abort_before_snapshot(state):
    h = openssl_host(extra_sim="Remv libimportant [1.0-1]\nInst libnew1 (2.0 Debian:13 [amd64])\n")
    result, provider = run(state, h)
    assert result.status == "aborted"
    assert "would remove libimportant" in result.reason
    assert "would newly install libnew1 2.0" in result.reason
    assert not provider.snaps and not helper_calls(h, "install")


def test_extra_dependency_upgrade_policy(state):
    extra = "Inst libc6 [2.41-12] (2.41-12+deb13u4 Debian-Security:13 [amd64])\n"
    result, _ = run(state, openssl_host(extra_sim=extra))
    assert result.status == "aborted" and "would also upgrade libc6" in result.reason
    result, _ = run(state, openssl_host(extra_sim=extra),
                    cfg=host_config({"allow_extra_upgrades": True}))
    assert result.status == "patched"
    assert "dependency upgrade libc6 2.41-12 -> 2.41-12+deb13u4" in result.notes


def test_allowed_extras_are_passed_to_install(state):
    # the helper installs only what it is given, so allowed extras must be named explicitly
    extra = ("Inst libc6 [2.41-12] (2.41-12+deb13u4 Debian-Security:13 [amd64])\n"
             "Inst libnew1 (2.0 Debian:13 [amd64])\n")
    h = openssl_host(extra_sim=extra)
    result, _ = run(state, h, cfg=host_config({"allow_extra_upgrades": True,
                                               "allow_new_packages": ["libnew1"]}))
    assert result.status == "patched", result.reason
    simulate, = helper_calls(h, "simulate")
    install, = helper_calls(h, "install")
    assert simulate[4:] == ["libssl3t64:amd64=3.5.7-1", "openssl=3.5.7-1"]
    assert install[4:] == simulate[4:] + ["libc6=2.41-12+deb13u4", "libnew1=2.0"]
    # without the policy nothing beyond the plan is ever passed
    h = openssl_host()
    run(state, h)
    assert helper_calls(h, "install")[0][4:] == helper_calls(h, "simulate")[0][4:]


def test_unhealthy_before_patch_aborts(state):
    h = openssl_host(healthy=False)
    result, provider = run(state, h)
    assert result.status == "aborted" and "fail before patching" in result.reason
    assert not provider.snaps


def test_healthchecks_are_mandatory(state):
    h = openssl_host()
    result, _ = run(state, h, cfg=host_config(healthchecks=[]))
    assert result.status == "aborted" and "no healthchecks" in result.reason
    result, _ = run(state, openssl_host(), cfg=host_config(healthchecks=[]), dry_run=True)
    assert result.status == "dry-run"
    assert "no healthchecks configured: a real run would abort" in result.notes


def test_snapshots_are_mandatory_unless_allowed(state):
    result, _ = run(state, openssl_host(), provider=NoSnapshots())
    assert result.status == "aborted" and "allow_without_snapshot" in result.reason
    h = openssl_host()
    result, _ = run(state, h, provider=NoSnapshots(),
                    cfg=host_config({"allow_without_snapshot": True}))
    assert result.status == "patched" and result.snapshot is None
    # without a snapshot a failed healthcheck can only be reported
    h = openssl_host(healthy_after_install=False)
    result, _ = run(state, h, provider=NoSnapshots(),
                    cfg=host_config({"allow_without_snapshot": True}))
    assert result.status == "failed" and "no snapshot to roll back to" in result.reason


def test_snapshot_not_supported_aborts(state):
    h = openssl_host()
    result, _ = run(state, h, provider=FakeProvider(h, ["mp0 on dir storage"]))
    assert result.status == "aborted" and "mp0 on dir storage" in result.reason


def test_identity_problem():
    guest = GuestIdentity("pve/lxc/139", "web01", frozenset({"bc:24:11:00:00:01"}))
    assert identity_problem(guest, "other", {"bc:24:11:00:00:01", "02:00:00:00:00:09"}) is None
    problem = identity_problem(guest, "web01", {"bc:24:11:00:00:02"})
    assert problem == ("pve/lxc/139 (web01) is not this host: none of its MAC addresses "
                       "(bc:24:11:00:00:01) is on web01; check snapshot.vmid")
    # only a guest without network devices is compared by name
    bare = GuestIdentity("pve/qemu/200", "Web01.example.org", frozenset())
    assert identity_problem(bare, "web01", set()) is None
    assert "its name is not the host's (db01)" in identity_problem(bare, "db01", set())
    assert "no name" in identity_problem(GuestIdentity("pve/qemu/200", "", frozenset()), "", set())


@pytest.mark.parametrize("dry_run", [False, True])
def test_wrong_guest_aborts_before_anything(state, dry_run):
    """A snapshot.vmid of another guest would snapshot it and roll it back on a failure."""
    h = openssl_host(macs=("bc:24:11:00:00:99",))
    result, provider = run(state, h, dry_run=dry_run)
    assert result.status == "aborted" and result.stage == "preflight"
    assert "node/lxc/100 (web01) is not this host" in result.reason
    assert provider.snaps == {} and not helper_calls(h, "update")


def test_guest_identity_error_aborts(state):
    h = openssl_host()
    provider = FakeProvider(h)
    provider.identity = lambda: (_ for _ in ()).throw(SnapshotError("HTTP 403 Forbidden"))
    result, _ = run(state, h, provider=provider)
    assert result.status == "aborted" and "HTTP 403" in result.reason
    assert provider.snaps == {}


def test_helper_missing_aborts(state):
    result, _ = run(state, openssl_host(helper_ok=False))
    assert result.status == "aborted" and "no sudo rule for the helper" in result.reason


def test_candidate_must_reach_fixed_version(state):
    h = openssl_host()
    h.candidates = {"openssl": "3.5.2-1", "libssl3t64:amd64": "3.5.2-1"}
    result, _ = run(state, h)
    assert result.status == "nothing-to-do"
    assert "does not reach the fixed version 3.5.4-1" in result.reason


def test_blocked_candidate_is_skipped(state):
    h = openssl_host()
    block, errors, _ = parse_definition(defn(
        id="AW-2026-0009", package="openssl", action="block",
        affected=[{"release": "any", "ranges": [{"introduced": "3.5.7-1",
                                                  "fixed": "3.5.8-1"}]}]), "AW-2026-0009.yaml")
    assert not errors
    result, _ = run(state, h, definitions=[block])
    assert result.status == "nothing-to-do" and "blocked by AW-2026-0009" in result.reason


def test_policy_selection(state):
    h = openssl_host()
    result, _ = run(state, h, findings=[finding(severity=Severity.MEDIUM)])
    assert result.status == "nothing-to-do"
    result, _ = run(state, h, findings=[finding(severity=Severity.LOW, kev=True)])
    assert result.status == "patched"  # KEV overrides the severity filter
    h = openssl_host()
    result, _ = run(state, h, findings=[finding(definition="AW-1", action="report")])
    assert result.status == "nothing-to-do"  # a definition restricted it to reporting


def test_epoch_and_source_version_resolution(state):
    h = Host(installed={"bsdutils": "1:2.41-5"}, candidates={"bsdutils": "1:2.41.5-0+deb13u1"},
             sources={"bsdutils": "util-linux"},
             source_versions={"1:2.41.5-0+deb13u1": "2.41.5-0+deb13u1"})
    f = Finding("CVE-2026-2", "util-linux", "2.41-5", FindingStatus.FIXABLE,
                fixed_version="2.41.5-0+deb13u1", binaries=["bsdutils"],
                severity=Severity.HIGH)
    inv = HostInventory("web01", "debian", "13", "trixie", "13.1", "amd64",
                        [Package("bsdutils", "1:2.41-5", "amd64", "util-linux", "2.41-5", "ii ")])
    result = PatchRunner(state, [], sleep=lambda s: None).run(
        host_config(), inv, [f], "r1", ScriptedTransport(h), FakeProvider(h))
    assert result.status == "patched", result.reason
    assert result.items[0]["target_source_version"] == "2.41.5-0+deb13u1"


def test_reboot_if_required(state):
    h = openssl_host(reboot_required=True)
    result, _ = run(state, h, cfg=host_config({"reboot": "if-required"}))
    assert result.status == "patched" and result.rebooted and h.boots == 1
    h = openssl_host(reboot_required=True)
    result, _ = run(state, h)
    assert not result.rebooted and "reboot required, not allowed by policy" in result.notes


def test_needrestart_missing_and_list_mode(state):
    result, _ = run(state, openssl_host(needrestart=None))
    assert "needrestart not installed: services were not restarted" in result.notes
    result, _ = run(state, openssl_host(), cfg=host_config({"restart": "list"}))
    assert result.restarted == [] and "services need a restart: ssh.service" in result.notes
    h = openssl_host()
    run(state, h, cfg=host_config({"restart": "off"}))
    assert not helper_calls(h, "needrestart")


def test_restarted_lists_only_what_needrestart_restarted(state):
    # batch mode only lists, so the helper lists again after the restart: what is still
    # there (deferred by needrestart, or the restart failed) was not restarted
    h = openssl_host(needrestart="NEEDRESTART-SVC: ssh.service\nNEEDRESTART-SVC: dbus.service\n",
                     pending="APTWARDEN-PENDING: dbus.service\n")
    result, _ = run(state, h)
    assert result.status == "patched" and result.restarted == ["ssh.service"]
    assert any(n.startswith("services still need a restart") and n.endswith(": dbus.service")
               for n in result.notes)
    assert helper_calls(h, "needrestart")[0][-1] == "restart"
    result, _ = run(state, openssl_host())
    assert result.restarted == ["ssh.service"]
    assert not any("still need a restart" in n for n in result.notes)


def test_unexpected_error_after_install_rolls_back(state, monkeypatch):
    # anything but the expected error types used to escape run(): no rollback, no stored
    # result, no alert, and the rest of the patch run was lost
    def boom(self, result, host, t):
        raise KeyError("surprise")

    monkeypatch.setattr(PatchRunner, "_restart", boom)
    h = openssl_host()
    result, provider = run(state, h)
    assert result.status == "rolled-back" and result.alert
    assert "restart: unexpected error: KeyError: 'surprise'" in result.reason
    assert h.installed["openssl"] == "3.5.1-1" and len(provider.rolled_back) == 1
    assert state.patches("web01")[0]["status"] == "rolled-back"

    result, _ = run(state, openssl_host(), provider=NoSnapshots(),
                    cfg=host_config({"allow_without_snapshot": True}))
    assert result.status == "failed" and "unexpected error" in result.reason


def test_unexpected_error_before_the_snapshot_aborts(state, monkeypatch):
    from aptwarden.patch import planner

    def boom(*a, **kw):
        raise ValueError("odd apt output")

    monkeypatch.setattr(planner, "resolve", boom)
    h = openssl_host()
    result, provider = run(state, h)
    assert result.status == "aborted" and not result.alert
    assert result.reason == "plan: unexpected error: ValueError: odd apt output"
    assert not provider.snaps and not helper_calls(h, "install")
    assert state.patches("web01")[0]["status"] == "aborted"


def test_crashing_rollback_is_stored_as_failed_rollback(state):
    class Broken(FakeProvider):
        def rollback(self, ref):
            raise ValueError("not JSON")

    h = openssl_host(healthy_after_install=False)
    result, _ = run(state, h, provider=Broken(h))
    assert result.status == "rollback-failed" and result.alert
    assert "rollback failed: unexpected error: ValueError: not JSON" in result.reason
    assert state.patches("web01")[0]["status"] == "rollback-failed"
    out = PatchRunner(state, [], sleep=lambda s: None).manual_rollback(
        host_config(), ScriptedTransport(h), Broken(h),
        SnapshotRef(**result.snapshot), "r2")
    assert out.status == "rollback-failed" and "ValueError: not JSON" in out.reason


def test_healthcheck_that_raises_counts_as_failed(state):
    """A service that dies mid-response after the update makes http.client raise
    IncompleteRead, which is no OSError. The check must fail and trigger the rollback."""
    import socket
    import threading

    h = openssl_host()
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(5)

    def serve():
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            conn.recv(4096)
            patched = h.installed["openssl"] != "3.5.1-1"
            conn.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc"
                         if patched else b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        cfg = host_config(healthchecks=[{"http": f"http://127.0.0.1:{server.getsockname()[1]}/"}])
        result, provider = run(state, h, cfg=cfg)
    finally:
        server.close()
    assert result.status == "rolled-back", result.reason
    assert "healthchecks failed" in result.reason and "IncompleteRead" in result.reason
    assert h.installed["openssl"] == "3.5.1-1" and len(provider.rolled_back) == 1


def test_repeated_results_are_flagged(state):
    h = openssl_host(healthy=False)
    first, _ = run(state, h)
    second, _ = run(state, h)
    assert not first.repeated and second.repeated


def test_manual_rollback(state):
    h = openssl_host()
    result, provider = run(state, h)
    ref = SnapshotRef(**result.snapshot)
    out = PatchRunner(state, [], sleep=lambda s: None).manual_rollback(
        host_config(), ScriptedTransport(h), provider, ref, "r2")
    assert out.status == "rolled-back" and h.installed["openssl"] == "3.5.1-1"
    assert not out.unhealthy_after_rollback and out.reason == f"manual rollback to {ref.name}"
    assert state.snapshots("web01", state=None)[0]["state"] == "rolled-back"


def test_manual_rollback_with_failing_healthchecks(state):
    h = openssl_host()
    result, provider = run(state, h)
    provider.healthy_after_rollback = False
    out = PatchRunner(state, [], sleep=lambda s: None).manual_rollback(
        host_config(), ScriptedTransport(h), provider, SnapshotRef(**result.snapshot), "r2")
    assert out.status == "rolled-back" and out.unhealthy_after_rollback
    assert "healthchecks still fail after rollback" in out.reason
    assert out.health_after == ["systemd ssh.service: FAILED (failed)"]


# real messages captured from a Debian 13 host
@pytest.mark.parametrize("stdout, stderr, feature, expected", [
    (f"aptwarden-helper {HELPER_VERSION}\n", "", "patch", None),
    (f"aptwarden-helper {HELPER_VERSION}\n", "", "pin", None),
    # a minimum per feature, not the exact version: older hosts keep patching
    ("aptwarden-helper 3\n", "", "patch", None),
    ("aptwarden-helper 3\n", "", "pin",
     "outdated helper (aptwarden-helper 3; enforce_block: pin needs version 4 or newer): "
     f"update it to version {HELPER_VERSION}; see README"),
    ("aptwarden-helper 2\n", "", "patch",
     "outdated helper (aptwarden-helper 2; patching needs version 3 or newer)"),
    # a newer helper than this aptwarden knows is fine
    ("aptwarden-helper 99\n", "", "patch", None),
    ("aptwarden-helper 99\n", "", "pin", None),
    ("aptwarden-helper x\n", "", "patch", "outdated helper (aptwarden-helper x;"),
    ("", "env: ‘sudo’: No such file or directory", "patch", "sudo is not installed"),
    ("", "sudo: a password is required", "pin", "no sudo rule for the helper"),
    ("", f"sudo: {HELPER}: command not found", "patch", "the helper is not installed at"),
    ("aptwarden-helper 0\n", "", "patch", "outdated helper (aptwarden-helper 0"),
    ("", "ssh_exchange_identification: boom", "patch", "helper not usable via sudo (ssh_"),
])
def test_explain_helper_failure(stdout, stderr, feature, expected):
    from aptwarden.patch.runner import explain_helper_failure

    r = CommandResult(["sudo"], 0 if stdout else 1, stdout, stderr)
    msg = explain_helper_failure(r, HELPER, feature)
    if expected is None:
        assert msg is None
    else:
        assert expected in msg and "see README" in msg


def test_helper_version_and_missing_features():
    from aptwarden.patch.runner import (
        HELPER_FEATURES,
        helper_version,
        missing_helper_features,
    )

    assert helper_version("aptwarden-helper 3\n") == 3
    assert helper_version("aptwarden-helper 12") == 12
    for bad in ("aptwarden-helper", "aptwarden-helper 3a", "aptwarden-helper ³", "helper 3",
                "aptwarden-helper -1", ""):
        assert helper_version(bad) is None, bad
    assert missing_helper_features(4) == {"docker": 5}
    assert missing_helper_features(3) == {"pin": 4, "docker": 5}
    assert missing_helper_features(2) == {"patch": 3, "pin": 4, "docker": 5}
    assert missing_helper_features(HELPER_VERSION) == {}
    # the newest helper supports everything
    assert max(HELPER_FEATURES.values()) <= HELPER_VERSION


def test_patches_with_helper_3(state):
    """Patching needs helper 3, not the newest: a host that has not updated yet for an
    unrelated feature (pin) keeps being patched."""
    h = openssl_host()
    h.helper_version = 3
    result, _ = run(state, h)
    assert result.status == "patched", result.reason

    h = openssl_host()
    h.helper_version = 2
    result, _ = run(state, h)
    assert result.status == "aborted" and result.stage == "preflight"
    assert "patching needs version 3 or newer" in result.reason
    assert not any(c[3] in ("update", "install") for c in h.calls if c[0] == "sudo")


def test_no_newer_candidate_explains_versions(state):
    h = openssl_host()
    h.candidates = dict(h.installed)  # apt has nothing newer
    result, _ = run(state, h)
    assert result.status == "nothing-to-do"
    reason = result.skipped_items[0]["skipped"]
    assert "installed 3.5.1-1, fix needs 3.5.4-1" in reason
    assert "candidate 3.5.1-1" in reason and "security missing" in reason


def test_no_candidate_names_the_missing_source(state):
    # a fix only in Ubuntu Pro: say so instead of guessing at mirrors and point releases
    h = openssl_host()
    h.candidates = dict(h.installed)
    pro = "noble-apps-security (Ubuntu Pro)"
    result, _ = run(state, h, findings=[finding(missing_source=pro)])
    assert result.status == "nothing-to-do"
    assert result.skipped_items[0]["skipped"] == (
        f"fixed version 3.5.4-1 is only in {pro}, which the host's apt sources lack")


def test_explain_helper_failure_keeps_original_message():
    from aptwarden.patch.runner import explain_helper_failure

    r = CommandResult(["sudo"], 1, "", "env: ‘sudo’: No such file or directory")
    msg = explain_helper_failure(r, HELPER)
    assert msg.startswith("sudo is not installed on the host (host said: env: ‘sudo’: No such")


def test_nothing_to_do_explains_policy(state):
    h = openssl_host()
    findings = [finding("CVE-1", severity=Severity.MEDIUM), finding("CVE-2", severity=Severity.LOW),
                finding("CVE-3", severity=Severity.CRITICAL, definition="AW-1", action="report")]
    result, _ = run(state, h, findings=findings)
    assert result.status == "nothing-to-do"
    assert result.reason == ("3 fixable, none allowed by policy (auto-patch: critical, high + KEV):"
                             " 1 low, 1 medium, 1 restricted to report by a definition")
    result, _ = run(state, h, findings=[])
    assert result.reason == "no fixable vulnerabilities"


def test_severity_override_patches_medium_and_notes_it(state):
    h = openssl_host()
    from dataclasses import replace
    base = host_config()
    # set by `aptwarden patch --min-severity`, never accepted in the config file
    cfg = replace(base, policy={**base.policy, "severity_override": True,
                                "auto_patch_severities": ["critical", "high", "medium"]})
    result, _ = run(state, h, cfg=cfg, findings=[finding(severity=Severity.MEDIUM)])
    assert result.status == "patched", result.reason
    assert "manual severity override: auto-patch critical, high, medium" in result.notes
    assert state.patches("web01")[0]["notes"][0].startswith("manual severity override")


# --- patch_scope release -------------------------------------------------------------

def release_config(**policy):
    # the configuration refuses release without a snapshot provider; the tests pass the
    # provider directly
    cfg = host_config(policy)
    cfg.policy["patch_scope"] = "release"
    return cfg


def release_host(**kw) -> Host:
    h = openssl_host(**kw)
    h.installed["tzdata"] = "2026c-0+deb13u1"
    h.candidates["tzdata"] = "2026f-0+deb13u1"
    h.sources["tzdata"] = "tzdata"
    return h


def test_release_updates_everything_from_the_release(state):
    h = release_host()
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "patched", result.reason
    assert result.scope == "release"
    assert result.reason == "upgraded 3 packages (release updates)"
    assert h.installed == {"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1",
                           "tzdata": "2026f-0+deb13u1"}
    install, = helper_calls(h, "install")
    assert install[4:] == ["libssl3t64=3.5.7-1", "openssl=3.5.7-1", "tzdata=2026f-0+deb13u1"]
    assert [i["source_package"] for i in result.items] == ["openssl", "tzdata"]
    assert provider.snaps


def test_release_items_keep_the_vulnerabilities(state):
    h = release_host()
    result, _ = run(state, h, cfg=release_config())  # with the openssl finding
    openssl = next(i for i in result.items if i["source_package"] == "openssl")
    assert openssl["vulns"] == ["CVE-2026-1"] and openssl["severity"] == "critical"


def test_release_dry_run(state):
    h = release_host()
    result, provider = run(state, h, cfg=release_config(), findings=[], dry_run=True)
    assert result.status == "dry-run"
    assert result.reason == "would upgrade 3 packages (release updates)"
    assert not helper_calls(h, "install") and not provider.snaps


def test_release_nothing_pending(state):
    h = openssl_host()
    h.candidates = dict(h.installed)
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "nothing-to-do"
    assert result.reason == "no pending updates in trixie"
    assert helper_calls(h, "update") and not provider.snaps


def test_release_holds_back_foreign_versions(state):
    h = release_host()
    h.origins[("tzdata", "2026f-0+deb13u1")] = [BACKPORTS]
    h.kept_back = ["docker-ce"]
    result, _ = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "patched", result.reason
    assert result.reason == "upgraded 2 packages (release updates, 1 held back)"
    held, = result.skipped_items
    assert held["source_package"] == "tzdata"
    assert "Debian Backports trixie-backports" in held["skipped"]
    assert h.installed["tzdata"] == "2026c-0+deb13u1"
    assert "kept back by apt (held, pinned, phased or needs a removal): docker-ce" in result.notes


def test_release_installs_new_kernel_packages(state):
    h = openssl_host()
    h.installed["linux-image-amd64"] = "6.12.8+1"
    h.candidates["linux-image-amd64"] = "6.12.9+1"
    h.sources.update({"linux-image-amd64": "linux-signed-amd64",
                      "linux-image-6.12.9-amd64": "linux-signed-amd64"})
    h.source_versions["6.12.9-1"] = "6.12.9+1"
    h.new_packages = {"linux-image-6.12.9-amd64": "6.12.9-1"}
    result, _ = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "patched", result.reason
    simulate, = helper_calls(h, "simulate")
    assert "linux-image-6.12.9-amd64=6.12.9-1" in simulate
    assert h.installed["linux-image-6.12.9-amd64"] == "6.12.9-1"


def test_release_aborts_when_the_simulation_pulls_in_more(state):
    h = release_host(extra_sim="Inst docker-ce [27.0] (28.0 Example:trixie [amd64])\n")
    result, provider = run(state, h, cfg=release_config(allow_extra_upgrades=True), findings=[])
    assert result.status == "aborted"
    assert "would also upgrade docker-ce 27.0 -> 28.0" in result.reason
    assert not provider.snaps


def test_release_rolls_back_when_the_release_changes(state):
    h = release_host(codename_after_install="forky")
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "rolled-back"
    assert "the install changed the release: debian/trixie -> debian/forky" in result.reason
    assert h.codename == "trixie" and provider.rolled_back


def test_release_needs_a_snapshot(state):
    h = release_host()
    result, _ = run(state, h, cfg=release_config(allow_without_snapshot=True), findings=[],
                    provider=NoSnapshots())
    assert result.status == "aborted"
    assert result.reason.startswith("patch_scope release needs a snapshot provider")
    assert not helper_calls(h, "update")


def test_release_refuses_derivatives(state):
    from dataclasses import replace

    h = release_host()
    runner = PatchRunner(state, [], sleep=lambda s: None)
    inv = replace(inventory(h), os_id="raspbian")
    result = runner.run(release_config(), inv, [], "20261022T020000Z-0001",
                        ScriptedTransport(h), FakeProvider(h))
    assert result.status == "aborted"
    assert "supports Debian and Ubuntu themselves, not raspbian" in result.reason


def test_release_aborts_on_too_many_packages(state):
    h = openssl_host()
    for n in range(500):
        h.installed[f"pkg{n}"] = "1.0-1"
        h.candidates[f"pkg{n}"] = "1.0-2"
        h.sources[f"pkg{n}"] = f"src{n}"
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "aborted"
    assert result.reason.startswith("502 packages are more than the helper takes in one run")
    assert not provider.snaps and not helper_calls(h, "simulate")


def test_release_aborts_when_apt_cannot_simulate(state):
    h = release_host(upgrade_fails="E: The package lists or status file could not be parsed")
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "aborted"
    assert result.reason == ("apt upgrade simulation failed: The package lists or status file "
                             "could not be parsed")
    assert not provider.snaps


def test_release_refuses_invalid_package_names(state):
    h = release_host()
    h.new_packages = {"evil\x1b[31m": "1.0"}
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "aborted"
    assert result.reason.startswith("invalid package in apt's upgrade simulation")
    assert not provider.snaps


def test_security_scope_still_checks_the_release(state):
    h = openssl_host(codename_after_install="forky")
    result, _ = run(state, h)
    assert result.status == "rolled-back"
    assert "the install changed the release" in result.reason


UNREADABLE = "W: Unable to read /etc/apt/sources.list - open (13: Permission denied)\n"


class UnreadableSources(ScriptedTransport):
    """apt as the SSH user cannot read sources.list: it warns and sees no repository."""

    def run(self, argv, timeout=None):
        r = super().run(argv, timeout)
        if argv[:1] in (["apt-cache"], ["apt-get"]):
            return CommandResult(r.argv, r.returncode, r.stdout, r.stderr + UNREADABLE)
        return r


@pytest.mark.parametrize("scope", ["security", "release"])
def test_unreadable_sources_abort_instead_of_nothing_to_do(state, scope):
    h = release_host()
    cfg = release_config() if scope == "release" else host_config()
    runner = PatchRunner(state, [], sleep=lambda s: None)
    provider = FakeProvider(h)
    result = runner.run(cfg, inventory(h), [finding()], "20261022T020000Z-0002",
                        UnreadableSources(h), provider)
    assert result.status == "aborted"
    assert result.reason.startswith("apt cannot read /etc/apt/sources.list without root")
    assert not provider.snaps and not helper_calls(h, "simulate")


def test_release_needs_the_release_repositories(state):
    h = release_host(package_files="Package files:\n 100 /var/lib/dpkg/status\n"
                                   "     release a=now\n")
    result, provider = run(state, h, cfg=release_config(), findings=[])
    assert result.status == "aborted"
    assert result.reason.startswith("apt sees no repository of trixie itself on the host")
    assert not provider.snaps
