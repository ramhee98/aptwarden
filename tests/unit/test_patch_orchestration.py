import json
import shutil
import ssl
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from aptwarden.notify import Message, Notifier, noteworthy_patches
from aptwarden.patch.runner import HostPatchResult, PatchRunner
from aptwarden.runner import Runner, RunReport, _PatchLock, order_by_dependencies
from aptwarden.snapshot import GuestIdentity, SnapshotError, SnapshotRef, snapshot_name
from aptwarden.snapshot.proxmox import ProxmoxClient, ProxmoxSnapshots
from aptwarden.sources import SourceStatus
from aptwarden.state import HostRecord, utcnow
from tests.unit.test_patch_runner import (
    FakeProvider,
    ScriptedTransport,
    finding,
    inventory,
    openssl_host,
)


def cfg_with(make_config, notify=None, **policy):
    return make_config(notify=notify or {}, hosts=[
        {"name": "web01", "policy": {"modes": ["patch"], **policy},
         "healthchecks": [{"systemd": "ssh.service"}],
         "health": {"grace": 0, "retries": 1, "interval": 0}},
        {"name": "db01", "policy": {"modes": ["report"]}},
        {"name": "dev01", "policy": {"modes": ["dry-run"]}},
    ], sources={"debian_tracker": {"enabled": False}, "osv": {"enabled": False}},
        enrich={"cvss": {"enabled": False}, "kev": {"enabled": False}})


def test_eligibility(make_config):
    cfg = cfg_with(make_config, window=["Mon..Fri 02:00-04:00"])
    runner = Runner(cfg)
    monday_3am = datetime(2026, 10, 19, 3, 0)
    eligible, skipped = runner._eligible(cfg.hosts, False, False, monday_3am)
    assert [h.name for h in eligible] == ["web01"]
    assert dict(skipped) == {"db01": "patching not enabled for this host (policy.modes)",
                             "dev01": "patching not enabled for this host (policy.modes)"}
    _, skipped = runner._eligible(cfg.hosts, False, False, datetime(2026, 10, 19, 12, 0))
    assert dict(skipped)["web01"] == "outside the maintenance window"
    eligible, _ = runner._eligible(cfg.hosts, False, True, datetime(2026, 10, 19, 12, 0))
    assert [h.name for h in eligible] == ["web01"]  # --ignore-window
    eligible, skipped = runner._eligible(cfg.hosts, True, False, datetime(2026, 10, 19, 12, 0))
    assert [h.name for h in eligible] == ["web01", "dev01"]  # dry runs ignore the window
    runner.close()


def patch_setup(cfg, monkeypatch):
    h = openssl_host()
    provider = FakeProvider(h)
    sent = []

    class Collect(Notifier):
        name = "collect"

        def send(self, msg: Message):
            sent.append(msg)

    class Factory:
        def create(self, host):
            return ScriptedTransport(h)

        def cleanup(self):
            pass

    runner = Runner(cfg, transports=Factory(), providers=lambda host: provider,
                    notifiers=[Collect()],
                    patch_runner=PatchRunner(None, [], sleep=lambda s: None))
    runner._patch_runner.state = runner.state

    def open_findings():
        """CVE-2026-1 is open until openssl reaches 3.5.4-1."""
        return [] if h.installed["openssl"] >= "3.5.4-1" else [finding()]

    def fake_report(run, hosts, force, enforce_pins=True):
        run.sources = [SourceStatus("debian_tracker")]
        for host in hosts:
            record = HostRecord(run.run_id, host.name, "192.0.2.10", True, None, {},
                                [], utcnow(), open_findings())
            runner.state.save_host(run.run_id, record)
            run.hosts.append(record)
            run.inventories[host.name] = inventory(h)
        run.status = "ok"

    def fake_scan(run, hosts, enforce_pins):  # the scan after patching
        inv = inventory(h)
        inv.collected_at = utcnow()
        return {host.name: inv for host in hosts}, {host.name: open_findings() for host in hosts}

    monkeypatch.setattr(runner, "_report", fake_report)
    monkeypatch.setattr(runner, "_scan", fake_scan)
    return runner, h, sent


def test_patch_run_end_to_end(make_config, monkeypatch):
    cfg = cfg_with(make_config, notify={"patch_summary": "immediate"})
    runner, h, sent = patch_setup(cfg, monkeypatch)
    run = runner.patch(cfg.hosts, ignore_window=True)
    by_host = {p.host: p for p in run.patches}
    assert by_host["web01"].status == "patched"
    assert by_host["db01"].status == "skipped"
    assert run.status == "ok"
    # the new critical finding was fixed by the run: the scan after patching no longer
    # has it, so only the patch summary goes out
    assert [m.kind for m in sent] == ["summary"]
    assert "web01: patched" in sent[0].body and "openssl 3.5.1-1 -> 3.5.7-1" in sent[0].body

    # second run: nothing left, nothing to report
    sent.clear()
    h.candidates = dict(h.installed)
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "nothing-to-do"
    assert sent == []

    # a failed patch is an alert and marks the run partial
    h.installed = {"openssl": "3.5.1-1", "libssl3t64:amd64": "3.5.1-1"}
    h.candidates = {"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1"}
    h.healthy_after_install = False
    sent.clear()
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "rolled-back"
    assert run.status == "partial"
    assert [m.kind for m in sent] == ["alert", "summary"]
    assert "patching: web01 rolled-back" in sent[0].subject
    # still open after the rollback: alerted along with it
    assert "1 critical/KEV/blocked" in sent[0].subject
    runner.close()


def test_aborted_patch_marks_the_run_partial(make_config, monkeypatch):
    """Nothing changed, but the host was not patched: exit status 1 every time, a mail
    only when the reason is new."""
    cfg = cfg_with(make_config, notify={"patch_summary": "immediate"})
    runner, h, sent = patch_setup(cfg, monkeypatch)
    h.healthy = False  # healthchecks fail before patching
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "aborted"
    assert run.status == "partial"
    assert [m.kind for m in sent] == ["alert", "summary"]
    assert "web01: aborted (healthchecks fail before patching" in sent[1].body
    sent.clear()
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert run.status == "partial" and sent == []  # same reason: no second mail
    # a dry run that would abort fails as well
    h.healthy, h.helper_ok = True, False
    run = runner.patch(cfg.hosts, dry_run=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "aborted"
    assert run.status == "partial"
    runner.close()


def test_patch_digest_goes_into_the_next_report(make_config, monkeypatch):
    cfg = cfg_with(make_config)  # patch_summary: digest is the default
    runner, h, sent = patch_setup(cfg, monkeypatch)
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "patched"
    assert sent == []  # no patch mail, and the new critical finding waits for the report

    # a rollback still alerts at once
    h.installed = {"openssl": "3.5.1-1", "libssl3t64:amd64": "3.5.1-1"}
    h.candidates = {"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1"}
    h.healthy_after_install = False
    sent.clear()
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "rolled-back"
    assert [m.kind for m in sent] == ["alert"]
    assert "patching: web01 rolled-back" in sent[0].subject
    assert "critical/KEV" not in sent[0].subject

    # one report mail: the deferred finding alert on top of the summary, which lists
    # both patch runs, oldest first
    sent.clear()
    runner.report(cfg.hosts)
    [msg] = sent
    assert msg.kind == "alert"
    assert msg.subject.startswith("[aptwarden] ALERT: 3 critical/KEV/blocked")  # 3 hosts
    assert "1 patched, 1 rolled-back" in msg.subject
    body = msg.body
    assert body.index("CVE-2026-1") < body.index("aptwarden summary")
    assert "Patch runs since the last summary:" in body
    assert body.index("web01: patched") < body.index("web01: rolled-back")
    assert "openssl 3.5.1-1 -> 3.5.7-1" in body

    # ... and only once
    sent.clear()
    runner.report(cfg.hosts)
    [summary] = sent
    assert summary.kind == "summary"
    assert "Patch runs since" not in summary.body and "patched" not in summary.subject
    runner.close()


def test_patched_hosts_are_scanned_again(make_config, monkeypatch):
    """The run's record of a patched host is the scan after patching, so the status
    page does not show the fixed vulnerabilities until the next report."""
    cfg = cfg_with(make_config)
    runner, h, sent = patch_setup(cfg, monkeypatch)
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "patched"
    latest = runner.state.latest("web01")
    assert latest.run_id == run.run_id and latest.findings == []
    assert [r.findings for r in run.hosts] == [[]]
    assert runner.state.db.execute("SELECT count(*) FROM host_results WHERE run_id = ?",
                                   (run.run_id,)).fetchone()[0] == 1
    page = json.loads((cfg.state_dir / "www" / "status.json").read_text())
    [web01] = [x for x in page["hosts_detail"] if x["name"] == "web01"]
    assert web01["fixable"] == 0 and web01["last_patch"] == "patched"
    runner.close()


def test_only_changed_hosts_are_scanned_again(make_config, monkeypatch):
    cfg = cfg_with(make_config)
    runner, h, sent = patch_setup(cfg, monkeypatch)
    scans = []
    real_scan = runner._scan
    monkeypatch.setattr(runner, "_scan", lambda run, hosts, enforce_pins: (
        scans.append([x.name for x in hosts]) or real_scan(run, hosts, enforce_pins)))
    runner.patch(cfg.hosts, dry_run=True)
    h.healthy = False  # aborts before changing anything
    runner.patch(cfg.hosts, ignore_window=True)
    assert scans == []
    h.healthy, h.healthy_after_install = True, False  # rolled back: scanned again
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "rolled-back"
    assert scans == [["web01"]]
    assert [f.vuln_id for f in runner.state.latest("web01").findings] == ["CVE-2026-1"]
    runner.close()


def test_a_failed_scan_after_patching_keeps_the_one_before(make_config, monkeypatch):
    cfg = cfg_with(make_config)
    runner, h, sent = patch_setup(cfg, monkeypatch)
    monkeypatch.setattr(runner, "_scan", lambda run, hosts, enforce_pins: (
        {x.name: OSError("connection refused") for x in hosts}, {}))
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "patched"
    assert run.status == "ok"
    assert ("web01: scan after patching failed, its findings are from before patching "
            "until the next report: connection refused") in run.notes
    latest = runner.state.latest("web01")
    assert latest.ok and [f.vuln_id for f in latest.findings] == ["CVE-2026-1"]

    def crash(run, hosts, enforce_pins):
        raise RuntimeError("boom")

    monkeypatch.setattr(runner, "_scan", crash)
    h.installed = {"openssl": "3.5.1-1", "libssl3t64:amd64": "3.5.1-1"}
    run = runner.patch(cfg.hosts, ignore_window=True)
    assert {p.host: p.status for p in run.patches}["web01"] == "patched"
    assert any("scan after patching failed" in n and "boom" in n for n in run.notes)
    runner.close()


def test_noteworthy_patches_suppress_repeated_aborts():
    run = RunReport("r", "patch", "now")
    run.patches = [HostPatchResult("a", "r", status="aborted", repeated=True),
                   HostPatchResult("b", "r", status="aborted", repeated=False),
                   HostPatchResult("c", "r", status="nothing-to-do"),
                   HostPatchResult("d", "r", status="patched")]
    assert [p.host for p in noteworthy_patches(run)] == ["b", "d"]


def test_patch_lock(tmp_path):
    lock = _PatchLock(tmp_path / "patch.lock")
    with pytest.raises(RuntimeError, match="another patch run"):
        _PatchLock(tmp_path / "patch.lock")
    lock.release()
    _PatchLock(tmp_path / "patch.lock").release()


def test_rollback_and_cleanup_refuse_during_a_patch_run(make_config, capsys, monkeypatch):
    from types import SimpleNamespace

    from aptwarden import cli

    cfg = cfg_with(make_config)
    runner = Runner(cfg)
    runner.state.add_snapshot("fake", "node/lxc/100", "aptw_r", "web01", "r")
    runner.close()
    rollback = SimpleNamespace(host="web01", snapshot=None, yes=True)
    cleanup = SimpleNamespace(host=None, dry_run=False)
    providers = []
    monkeypatch.setattr(Runner, "provider",
                        lambda self, host: providers.append(host) or FakeProvider(openssl_host()))
    lock = _PatchLock(cfg.state_dir / "patch.lock")
    try:
        assert cli.cmd_rollback(rollback, cfg) == cli.EXIT_PROBLEM
        assert cli.cmd_snapshots_cleanup(cleanup, cfg) == cli.EXIT_PROBLEM
        err = capsys.readouterr().err
        assert err.count("the patch lock is held by another patch run, rollback or snapshot "
                         "cleanup, try again when it has finished") == 2
        assert providers == []  # nothing was touched
        # a dry run only reads
        assert cli.cmd_snapshots_cleanup(SimpleNamespace(host=None, dry_run=True), cfg) == 0
    finally:
        lock.release()
    # without a patch run both go ahead, and release the lock again
    assert cli.cmd_rollback(SimpleNamespace(host="web01", snapshot="other", yes=True),
                            cfg) == cli.EXIT_PROBLEM
    assert "no active aptwarden snapshot for web01 named other" in capsys.readouterr().err
    assert cli.cmd_snapshots_cleanup(cleanup, cfg) == 0
    _PatchLock(cfg.state_dir / "patch.lock").release()


def test_rollback_asks_before_taking_the_patch_lock(make_config, capsys, monkeypatch):
    from types import SimpleNamespace

    from aptwarden import cli

    cfg = cfg_with(make_config)
    runner = Runner(cfg)
    runner.state.add_snapshot("fake", "node/lxc/100", "aptw_r", "web01", "r")
    providers = []
    monkeypatch.setattr(Runner, "provider", lambda self, host: providers.append(host))

    def answer(prompt):
        # an open question holds no lock, so a patch run can start meanwhile ...
        _PatchLock(cfg.state_dir / "patch.lock").release()
        # ... and e.g. replace the snapshot
        runner.state.set_snapshot_state("fake", "node/lxc/100", "aptw_r", "deleted")
        return "y"

    monkeypatch.setattr("builtins.input", answer)
    args = SimpleNamespace(host="web01", snapshot=None, yes=False)
    assert cli.cmd_rollback(args, cfg) == cli.EXIT_PROBLEM
    assert "snapshots of web01 changed in the meantime" in capsys.readouterr().err
    assert providers == []
    runner.close()
    _PatchLock(cfg.state_dir / "patch.lock").release()  # released again


@pytest.mark.parametrize("healthy, code", [(True, 0), (False, 1)])
def test_rollback_exit_code_follows_the_healthchecks(make_config, capsys, monkeypatch,
                                                      healthy, code):
    from functools import partial
    from types import SimpleNamespace

    from aptwarden import cli

    cfg = cfg_with(make_config)
    h = openssl_host()
    provider = FakeProvider(h)
    provider.snaps["aptw_r"] = dict(h.installed)
    provider.healthy_after_rollback = healthy
    Runner(cfg).state.add_snapshot("fake", "node/lxc/100", "aptw_r", "web01", "r")

    class Factory:
        def create(self, host):
            return ScriptedTransport(h)

        def cleanup(self):
            pass

    monkeypatch.setattr(Runner, "provider", lambda self, host: provider)
    monkeypatch.setattr("aptwarden.transport.TransportFactory", Factory)
    monkeypatch.setattr("aptwarden.patch.runner.PatchRunner",
                        partial(PatchRunner, sleep=lambda s: None))
    assert cli.cmd_rollback(SimpleNamespace(host="web01", snapshot=None, yes=True), cfg) == code
    out = capsys.readouterr().out
    assert out.startswith("web01: rolled-back (manual rollback to aptw_r")
    assert ("healthchecks still fail after rollback" in out) is not healthy


def test_snapshot_cleanup(make_config):
    cfg = cfg_with(make_config)
    h = openssl_host()
    provider = FakeProvider(h)
    runner = Runner(cfg, providers=lambda host: provider)
    st = runner.state
    for name in ("aptw_old", "aptw_new", "aptw_gone", "aptw_rolled"):
        st.add_snapshot("fake", "node/lxc/100", name, "web01", "r")
    st.set_snapshot_state("fake", "node/lxc/100", "aptw_rolled", "rolled-back")
    provider.snaps = {"aptw_old": {}, "aptw_new": {}, "aptw_rolled": {}}
    st.db.execute("UPDATE snapshots SET created_at = ? WHERE name IN ('aptw_old', 'aptw_rolled')",
                  ((datetime.now(UTC) - timedelta(days=8)).isoformat(),))
    st.db.commit()
    web = cfg.select_hosts(["web01"])

    assert sorted(runner.cleanup_snapshots(web, dry_run=True)) == [
        "web01: would delete snapshot aptw_old", "web01: would delete snapshot aptw_rolled"]
    assert "aptw_old" in provider.snaps
    assert sorted(runner.cleanup_snapshots(web)) == [
        "web01: deleted snapshot aptw_old", "web01: deleted snapshot aptw_rolled"]
    states = {s["name"]: s["state"] for s in st.snapshots("web01", state=None)}
    assert states == {"aptw_old": "deleted", "aptw_new": "active", "aptw_gone": "gone",
                      "aptw_rolled": "deleted"}

    # a snapshot needed for a manual rollback survives its age
    st.add_snapshot("fake", "node/lxc/100", "aptw_keep", "web01", "r2")
    provider.snaps["aptw_keep"] = {}
    st.db.execute("UPDATE snapshots SET created_at = '2020-01-01T00:00:00+00:00' "
                  "WHERE name = 'aptw_keep'")
    st.save_patch("r2", "web01", "needs-manual-rollback", "2026-10-22T00:00:00+00:00", {
        "status": "needs-manual-rollback",
        "snapshot": {"provider": "fake", "target": "node/lxc/100", "name": "aptw_keep"}})
    assert runner.cleanup_snapshots(web) == []
    # also when a later run skipped the host because a dependency failed
    st.save_patch("r3", "web01", "skipped", "2026-10-23T00:00:00+00:00",
                  {"status": "skipped", "reason": "dependency proxy01 failed"})
    assert runner.cleanup_snapshots(web) == []
    runner.close()


def test_snapshot_name():
    assert snapshot_name("20261022T161054Z-9d0d") == "aptw_20261022T161054Z_9d0d"
    assert len(snapshot_name("x" * 100)) == 40


# --- Proxmox --------------------------------------------------------------------

class FakeApi:
    def __init__(self):
        self.calls = []
        self.feature = 1
        self.config = {}

    def request(self, method, path, params=None):
        self.calls.append((method, path, params))
        if path.endswith("/feature"):
            return {"hasFeature": self.feature}
        if path.endswith("/config"):
            return self.config
        if path.endswith("/snapshot") and method == "GET":
            return [{"name": "current"}, {"name": "aptw_x"}, {"name": "manual"}]
        return "UPID:R720:1:2:3:vzsnapshot:139:aptwarden@pam!t:"

    def wait_task(self, node, upid, timeout=None):
        self.calls.append(("WAIT", upid, None))


def test_proxmox_provider_calls():
    api = FakeApi()
    p = ProxmoxSnapshots(api, "R720", "lxc", 139)
    assert p.check() == []
    api.feature = 0
    assert "snapshots not supported" in p.check()[0]
    ref = p.create("aptw_1", "test")
    assert ref == SnapshotRef("proxmox", "R720/lxc/139", "aptw_1")
    assert api.calls[2] == ("POST", "/nodes/R720/lxc/139/snapshot",
                            {"snapname": "aptw_1", "description": "test"})
    p.rollback(ref)
    assert ("POST", "/nodes/R720/lxc/139/snapshot/aptw_1/rollback", {"start": 1}) in api.calls
    p.delete(ref)
    assert ("DELETE", "/nodes/R720/lxc/139/snapshot/aptw_1", None) in api.calls
    assert p.list() == ["aptw_x", "manual"]
    # never touches foreign snapshots or other guests
    with pytest.raises(SnapshotError):
        p.delete(SnapshotRef("proxmox", "R720/lxc/139", "manual"))
    with pytest.raises(SnapshotError):
        p.rollback(SnapshotRef("proxmox", "R720/lxc/138", "aptw_1"))
    api.config = {"hostname": "throw0", "net0": "name=eth0,bridge=vmbr0,hwaddr=BC:24:11:7E:6D:01,"
                                                "ip=dhcp,tag=49,type=veth",
                  "net1": "name=eth1,bridge=vmbr1,hwaddr=bc:24:11:7e:6d:02", "mp0": "local:1"}
    assert p.identity() == GuestIdentity("R720/lxc/139", "throw0", frozenset(
        {"bc:24:11:7e:6d:01", "bc:24:11:7e:6d:02"}))
    q = ProxmoxSnapshots(FakeApi(), "R720", "qemu", 200, vmstate=True)
    q.client.config = {"name": "db01", "net0": "virtio=BC:24:11:AA:BB:CC,bridge=vmbr0,firewall=1",
                       "hostname": "ignored"}
    assert q.identity() == GuestIdentity("R720/qemu/200", "db01",
                                         frozenset({"bc:24:11:aa:bb:cc"}))
    q.client.config = ["unexpected"]
    with pytest.raises(SnapshotError):
        q.identity()
    q.client.calls.clear()
    q.create("aptw_2", "vm")
    assert q.client.calls[0][2]["vmstate"] == 1


@pytest.fixture
def tls_server(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("needs openssl")
    key, cert = tmp_path / "key.pem", tmp_path / "cert.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                    "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=pve", "-days", "1",
                    "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
    fp = subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", "-fingerprint",
                         "-sha256"], check=True, capture_output=True, text=True
                        ).stdout.strip().split("=", 1)[1]
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen["auth"] = self.headers.get("Authorization")
            body = json.dumps({"data": {"version": "9.2.11"}}).encode()
            if self.path.endswith("/html"):  # a proxy's error page instead of the API
                body = b"<html>maintenance</html>"
            elif self.path.endswith("/list"):
                body = b"[1, 2]"
            elif "/tasks/odd/" in self.path:
                body = b'{"data": "running"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"https://127.0.0.1:{server.server_address[1]}", fp, seen
    server.shutdown()


def test_proxmox_client_pins_certificate(tls_server, tmp_path):
    url, fp, seen = tls_server
    (tmp_path / "token").write_text("00000000-1111-2222-3333-444444444444\n")
    settings = {"url": url, "token_id": "aptwarden@pam!t", "token_file": "token",
                "tls_fingerprint": fp}
    client = ProxmoxClient(settings, tmp_path)
    assert client.request("GET", "/version") == {"version": "9.2.11"}
    assert seen["auth"] == "PVEAPIToken=aptwarden@pam!t=00000000-1111-2222-3333-444444444444"
    wrong = ProxmoxClient({**settings, "tls_fingerprint": "AA:" * 31 + "AA"}, tmp_path)
    with pytest.raises(SnapshotError, match="fingerprint mismatch"):
        wrong.request("GET", "/version")
    unpinned = ProxmoxClient({**settings, "tls_fingerprint": None}, tmp_path)
    with pytest.raises(SnapshotError, match="CERTIFICATE_VERIFY_FAILED"):
        unpinned.request("GET", "/version")  # self-signed, no CA, no pin: refused


def test_proxmox_client_turns_odd_answers_into_snapshot_errors(tls_server, tmp_path):
    url, fp, _ = tls_server
    (tmp_path / "token").write_text("t\n")
    client = ProxmoxClient({"url": url, "token_id": "aptwarden@pam!t", "token_file": "token",
                            "tls_fingerprint": fp}, tmp_path)
    with pytest.raises(SnapshotError, match="not JSON"):
        client.request("GET", "/html")
    with pytest.raises(SnapshotError, match="unexpected response"):
        client.request("GET", "/list")
    with pytest.raises(SnapshotError, match="no task id"):
        client.wait_task("pve", None)
    with pytest.raises(SnapshotError, match="unexpected status response"):
        client.wait_task("pve", "odd", timeout=1)


def test_a_crashing_host_does_not_stop_the_patch_run(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("a", []), ("b", ["a"]), ("c", []))
    runner, patched = dependency_runner(cfg, monkeypatch, {})
    real = runner._patch_runner.run

    def run(host, *args, **kw):
        if host.name == "a":
            raise RuntimeError("database is locked")
        return real(host, *args, **kw)

    monkeypatch.setattr(runner._patch_runner, "run", run)
    report = runner.patch(cfg.hosts, ignore_window=True, notify=False)
    by_host = {p.host: p for p in report.patches}
    assert by_host["a"].status == "failed" and by_host["a"].alert
    assert "unexpected error: RuntimeError: database is locked" in by_host["a"].reason
    assert by_host["b"].status == "skipped" and by_host["b"].reason == "dependency a failed"
    assert by_host["c"].status == "patched" and patched == ["c"]
    assert report.status == "partial"
    assert runner.state.patches("a")[0]["status"] == "failed"
    runner.close()


def test_cli_severity_override_maps_and_leaves_config_alone(make_config, tmp_path, monkeypatch):
    import json

    from aptwarden import cli

    cfg = cfg_with(make_config)
    config_file = tmp_path / "config.yaml"
    config_file.write_text(json.dumps(cfg.raw))
    seen = []

    def fake_patch(self, hosts, **kw):
        seen.append(kw["severities"])
        return RunReport("r", "patch", "now", status="ok")

    monkeypatch.setattr(Runner, "patch", fake_patch)
    base = ["-c", str(config_file), "-q", "patch", "--host", "web01"]
    assert cli.main(base) == 0
    assert cli.main(base + ["--min-severity", "medium"]) == 0
    assert cli.main(base + ["--all-severities"]) == 0
    assert seen == [None, ["critical", "high", "medium"],
                    ["critical", "high", "medium", "low", "unknown"]]
    with pytest.raises(SystemExit):
        cli.main(base + ["--all-severities", "--min-severity", "low"])


def test_runner_override_is_per_run(make_config, monkeypatch):
    cfg = cfg_with(make_config)
    h = openssl_host()
    seen = []

    class Factory:
        def create(self, host):
            return ScriptedTransport(h)

        def cleanup(self):
            pass

    class Capture(PatchRunner):
        def run(self, host, *a, **kw):
            seen.append(dict(host.policy))
            return HostPatchResult(host.name, "r", status="nothing-to-do")

    runner = Runner(cfg, transports=Factory(), providers=lambda host: FakeProvider(h),
                    patch_runner=Capture(None, []))

    def fake_report(run, hosts, force, enforce_pins=True):
        run.sources = [SourceStatus("debian_tracker")]
        for host in hosts:
            run.hosts.append(HostRecord(run.run_id, host.name, "x", True, None, {}, [], "now", []))
            run.inventories[host.name] = inventory(h)
        run.status = "ok"

    monkeypatch.setattr(runner, "_report", fake_report)
    run = runner.patch(cfg.select_hosts(["web01"]), ignore_window=True, notify=False,
                       severities=["critical", "high", "medium", "low", "unknown"])
    assert seen[0]["auto_patch_severities"][-1] == "unknown" and seen[0]["severity_override"]
    assert "manual severity override for this run" in run.notes[0]
    # the configuration itself is untouched
    assert cfg.select_hosts(["web01"])[0].policy["auto_patch_severities"] == ["critical", "high"]
    assert "severity_override" not in cfg.select_hosts(["web01"])[0].policy
    runner.close()


def dependency_cfg(make_config, *hosts):
    return make_config(hosts=[
        {"name": name, "depends_on": deps, "policy": {"modes": ["patch"]},
         "healthchecks": [{"systemd": "ssh.service"}]} for name, deps in hosts],
        sources={"debian_tracker": {"enabled": False}, "osv": {"enabled": False}},
        enrich={"cvss": {"enabled": False}, "kev": {"enabled": False}})


def dependency_runner(cfg, monkeypatch, statuses):
    """Runner whose PatchRunner records the patched hosts and answers with
    ``statuses[host]`` (default patched)."""
    h = openssl_host()
    patched = []

    class Factory:
        def create(self, host):
            return ScriptedTransport(h)

        def cleanup(self):
            pass

    class Capture(PatchRunner):
        def run(self, host, inv, findings, run_id, transport, provider, dry_run=False):
            patched.append(host.name)
            return HostPatchResult(host.name, run_id, dry_run,
                                   status=statuses.get(host.name, "patched"))

    runner = Runner(cfg, transports=Factory(), providers=lambda host: FakeProvider(h),
                    patch_runner=Capture(None, []))

    def fake_report(run, hosts, force, enforce_pins=True):
        run.sources = [SourceStatus("debian_tracker")]
        for host in hosts:
            run.hosts.append(HostRecord(run.run_id, host.name, "x", True, None, {}, [], "now", []))
            run.inventories[host.name] = inventory(h)
        run.status = "ok"

    monkeypatch.setattr(runner, "_report", fake_report)
    return runner, patched


def test_order_by_dependencies(make_config):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("mail01", []),
                         ("proxy01", ["dns01"]), ("dns01", []), ("app01", ["dns01"]))
    assert [h.name for h in order_by_dependencies(cfg.hosts)] == [
        "mail01", "dns01", "proxy01", "web01", "app01"]
    # without dependencies, the configured order stays
    cfg = dependency_cfg(make_config, ("b", []), ("a", []), ("c", []))
    assert [h.name for h in order_by_dependencies(cfg.hosts)] == ["b", "a", "c"]
    # a dependency outside the run does not hold anything back
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("proxy01", []))
    assert [h.name for h in order_by_dependencies(cfg.select_hosts(["web01"]))] == ["web01"]


@pytest.mark.parametrize("status", ["rolled-back", "failed", "aborted"])
def test_failed_dependency_skips_dependents(make_config, monkeypatch, status):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("blog01", ["web01"]),
                         ("proxy01", []), ("mail01", []))
    runner, patched = dependency_runner(cfg, monkeypatch, {"proxy01": status})
    run = runner.patch(cfg.hosts, ignore_window=True, notify=False)
    assert patched == ["proxy01", "mail01"]
    by_host = {p.host: p for p in run.patches}
    assert by_host["web01"].status == "skipped"
    assert by_host["web01"].reason == f"dependency proxy01 {status}"
    assert by_host["blog01"].reason == "dependency web01 skipped"  # transitively
    assert "patch order: proxy01, web01, blog01, mail01" in run.notes
    runner.close()


def test_harmless_dependency_results_do_not_skip(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("proxy01", []))
    runner, patched = dependency_runner(cfg, monkeypatch, {"proxy01": "nothing-to-do"})
    run = runner.patch(cfg.hosts, ignore_window=True, notify=False)
    assert patched == ["proxy01", "web01"]
    assert run.status == "ok"
    runner.close()


def test_dependency_outside_the_run(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("proxy01", []))
    proxy = cfg.select_hosts(["proxy01"])[0]
    proxy.policy["window"] = ["Sat 02:00-03:00"]  # closed on a Monday noon
    runner, patched = dependency_runner(cfg, monkeypatch, {})
    run = runner.patch(cfg.hosts, now=datetime(2026, 10, 19, 12, 0), notify=False)
    assert patched == ["web01"]
    assert {p.host: p.status for p in run.patches} == {"proxy01": "skipped", "web01": "patched"}
    assert not any(n.startswith("patch order") for n in run.notes)
    runner.close()


def test_dry_run_shows_order_and_dependents(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("proxy01", []))
    runner, patched = dependency_runner(cfg, monkeypatch, {})
    run = runner.patch(cfg.hosts, dry_run=True, notify=False)
    assert patched == ["proxy01", "web01"]
    assert run.notes[:2] == ["patch order: proxy01, web01",
                             "web01 is skipped if proxy01 fails"]
    runner.close()


def test_dependency_skips_are_in_the_patch_history(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("web01", ["proxy01"]), ("blog01", ["web01"]),
                         ("proxy01", []))
    runner, _ = dependency_runner(cfg, monkeypatch, {"proxy01": "failed"})
    runner.patch(cfg.hosts, dry_run=True, notify=False)
    assert runner.state.patches() == []  # a dry run stores nothing
    run = runner.patch(cfg.hosts, ignore_window=True, notify=False)
    stored = {p["host"]: p for p in runner.state.patches()}
    assert {h: (p["status"], p["reason"], p["run_id"]) for h, p in stored.items()} == {
        "web01": ("skipped", "dependency proxy01 failed", run.run_id),
        "blog01": ("skipped", "dependency web01 skipped", run.run_id)}
    assert stored["web01"]["finished_at"] == stored["web01"]["started_at"]
    # the history shows them, the last run that ran leaves them out
    assert runner.state.patches("web01", 1, skipped=False) == []
    runner.close()


def test_window_skips_stay_out_of_the_patch_history(make_config, monkeypatch):
    cfg = dependency_cfg(make_config, ("web01", []))
    cfg.hosts[0].policy["window"] = ["Sat 02:00-03:00"]  # closed on a Monday noon
    runner, _ = dependency_runner(cfg, monkeypatch, {})
    run = runner.patch(cfg.hosts, now=datetime(2026, 10, 19, 12, 0, tzinfo=UTC),
                       notify=False)
    assert [p.status for p in run.patches] == ["skipped"]
    assert runner.state.patches() == []  # every timer run outside the window would add one
    runner.close()


def test_a_skip_does_not_make_an_abort_new(make_config):
    from aptwarden.patch.runner import save_result

    runner = Runner(cfg_with(make_config))
    st = runner.state

    def result(run_id, status, reason, started):
        r = HostPatchResult("web01", run_id, status=status, reason=reason)
        r.started_at = started
        save_result(st, r)
        return r

    assert not result("r1", "aborted", "held", "2026-10-20T02:00:00+00:00").repeated
    skip = result("r2", "skipped", "dependency proxy01 failed", "2026-10-21T02:00:00+00:00")
    assert not skip.repeated
    assert result("r3", "aborted", "held", "2026-10-22T02:00:00+00:00").repeated
    assert result("r4", "skipped", "dependency proxy01 failed",
                  "2026-10-23T02:00:00+00:00").repeated is False  # an abort came between
    assert [p["run_id"] for p in st.patches("web01")] == ["r4", "r3", "r2", "r1"]
    assert [p["run_id"] for p in st.patches("web01", skipped=False)] == ["r3", "r1"]
    runner.close()


def test_patches_lists_versions_below_each_run(make_config, capsys):
    from types import SimpleNamespace

    from aptwarden import cli

    cfg = cfg_with(make_config)
    runner = Runner(cfg)
    items = [{"source_package": "openssl", "installed": "3.5.1-1",
              "target_source_version": "3.5.4-1"},
             {"source_package": "curl", "installed": "8.14.1-2",
              "target_source_version": "8.14.1-2+deb13u1"}]
    runner.state.save_patch("p1", "web01", "patched", "2026-10-23T02:00:00+00:00", {
        "host": "web01", "status": "patched", "started_at": "2026-10-23T02:00:00+00:00",
        "reason": "upgraded 5 packages", "items": items, "snapshot": None})
    runner.state.save_patch("p2", "web01", "nothing-to-do", "2026-10-24T02:00:00+00:00", {
        "host": "web01", "status": "nothing-to-do", "started_at": "2026-10-24T02:00:00+00:00",
        "reason": "", "items": [], "snapshot": None})
    runner.close()
    assert cli.cmd_patches(SimpleNamespace(host=None, limit=20), cfg) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[1].split()[2] == "nothing-to-do"
    assert lines[2].split()[2] == "patched"
    assert lines[3:] == ["    openssl 3.5.1-1 -> 3.5.4-1",
                         "    curl 8.14.1-2 -> 8.14.1-2+deb13u1"]


def test_patch_run_release_scope_end_to_end(make_config, monkeypatch):
    cfg = cfg_with(make_config, notify={"patch_summary": "immediate"})
    cfg.hosts[0].policy["patch_scope"] = "release"  # the test provider stands in for Proxmox
    runner, h, sent = patch_setup(cfg, monkeypatch)
    h.installed["tzdata"] = "2026c-0+deb13u1"
    h.candidates["tzdata"] = "2026f-0+deb13u1"
    h.sources["tzdata"] = "tzdata"
    run = runner.patch(cfg.hosts, ignore_window=True)
    web = next(p for p in run.patches if p.host == "web01")
    assert web.status == "patched", web.reason
    assert web.scope == "release" and h.installed["tzdata"] == "2026f-0+deb13u1"
    summary = sent[-1]
    assert summary.kind == "summary"
    assert "web01: patched (upgraded 3 packages (release updates))" in summary.body
    assert "tzdata 2026c-0+deb13u1 -> 2026f-0+deb13u1  (release update)" in summary.body
    assert "openssl 3.5.1-1 -> 3.5.7-1  (1 vulnerabilities, critical)" in summary.body
