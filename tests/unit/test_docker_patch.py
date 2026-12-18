"""Docker updates in the patch pipeline (docker.update), with a scripted host."""

import json

import pytest

from aptwarden import docker
from aptwarden.snapshot import NoSnapshots
from aptwarden.state import State
from aptwarden.transport import TransportError
from tests.unit.test_patch_runner import (
    HELPER,
    FakeProvider,
    Host,
    ScriptedTransport,
    finding,
    helper_calls,
    host_config,
    inventory,
)

OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64
DB = "sha256:" + "3" * 64
D_OLD = "sha256:" + "a" * 64
D_NEW = "sha256:" + "b" * 64
TARGETS = "APTWARDEN-TARGETS: 1\nAPTWARDEN-TARGET: compose web /srv/web\n"


@pytest.fixture
def state(tmp_path):
    s = State(tmp_path / "state.db")
    yield s
    s.close()


class DockerHost(Host):
    """A scripted host with compose project web: nginx (outdated) and db (current)."""

    def __init__(self, *a, targets=TARGETS, break_on_update=False, stay_old=False,
                 pull_fails=False, same_image=False, **kw):
        super().__init__(*a, **kw)
        self.targets = targets
        self.break_on_update = break_on_update
        self.stay_old = stay_old
        self.pull_fails = pull_fails
        # the registry's new digest names the image the host already has
        self.same_image = same_image
        self.pulled = False
        self.up_fails = None
        self.up_lost = False
        self.check_refuses = ""
        self.containers = {"web-nginx-1": ("web", "nginx", "nginx:1.27", OLD),
                           "web-db-1": ("web", "db", "postgres:16", DB)}
        self.images = {OLD: ["nginx@" + D_OLD], NEW: ["nginx@" + D_NEW],
                       DB: ["postgres@sha256:" + "d" * 64]}

    def listing(self) -> str:
        lines = [f"APTWARDEN-DOCKER: 1 containers={len(self.containers)}"]
        for name, (project, service, ref, image) in self.containers.items():
            lines.append("C " + json.dumps({
                "id": "f" * 64, "name": "/" + name, "image": ref, "image_id": image,
                "state": "running", "health": None, "restart": "always",
                "project": project, "service": service}))
        for image in sorted({c[3] for c in self.containers.values()}):
            lines.append("I " + json.dumps({"id": image, "repo_tags": [],
                                            "repo_digests": self.images[image],
                                            "os": "linux", "arch": "amd64"}))
        return "\n".join(lines) + "\n"


class DockerTransport(ScriptedTransport):
    def run(self, argv, timeout=None):
        h = self.h
        if argv[:4] != ["sudo", "-n", HELPER, "docker"]:
            return super().run(argv, timeout)
        h.calls.append(argv)
        from aptwarden.transport import CommandResult

        def ok(out="", rc=0, err=""):
            return CommandResult(argv, rc, out, err)

        sub, args = argv[4], argv[5:]
        if h.up_lost and sub == "up":
            h.containers[args[1]] = h.containers[args[1]][:3] + (NEW,)
            h.containers[f"{args[1]}.aptw-{args[2]}"] = ("", "", "nginx:1.27", OLD)
            h.healthy = False
            raise TransportError("ssh: connection lost")
        if sub == "check":
            if h.check_refuses:
                return ok(rc=2, err=f"aptwarden-helper: {h.check_refuses}\n")
            return ok()
        if sub == "list":
            return ok(h.listing())
        if sub == "targets":
            return ok(h.targets)
        if sub == "pull":
            if h.pull_fails:
                return ok(rc=1, err="Error response from daemon: manifest unknown")
            h.pulled = True
            if h.same_image:
                h.images[OLD] = h.images[OLD] + ["nginx@" + D_NEW]
                h.stay_old = True
            return ok()
        if sub in ("up", "revert") and args[0] == "container":
            name, token = args[1], args[2]
            p, svc, ref, image = h.containers[name]
            if sub == "up":
                if h.up_fails is not None:
                    return ok(rc=h.up_fails, err="port is already allocated; app was put back")
                h.containers[f"{name}.aptw-{token}"] = (p, svc, ref, image)
                h.containers[name] = (p, svc, ref, NEW)
                if h.break_on_update:
                    h.healthy = False
            else:
                h.containers[name] = h.containers.pop(f"{name}.aptw-{token}")
                h.healthy = True
            return ok()
        if sub == "up":
            project, services = args[1], args[2:]
            for name, (p, svc, ref, _image) in list(h.containers.items()):
                if p == project and svc in services and h.pulled and not h.stay_old \
                        and ref == "nginx:1.27":
                    h.containers[name] = (p, svc, ref, NEW)
            if h.break_on_update:
                h.healthy = False
            return ok()
        if sub == "revert":
            project = args[1]
            for spec in args[2:]:
                svc, image = spec.split("=")
                for name, (p, s, ref, _) in list(h.containers.items()):
                    if p == project and s == svc:
                        h.containers[name] = (p, s, ref, image)
            h.healthy = True
            return ok()
        return ok(rc=2, err="usage")


def docker_inventory(h):
    inv = inventory(h)
    inv.docker = docker.parse_list(h.listing())
    docker.classify(inv.docker, {"docker.io"})
    docker.apply_digests(inv.docker, {"docker.io/library/nginx:1.27": D_NEW,
                                      "docker.io/library/postgres:16": "sha256:" + "d" * 64})
    return inv


def run_docker(state, h, *, findings=(), provider=None, dry_run=False, docker_cfg=None,
               policy=None, **host):
    from aptwarden.patch.runner import PatchRunner

    cfg = host_config(policy=policy, docker={"enabled": True, "update": True,
                                             **(docker_cfg or {})}, **host)
    provider = provider if provider is not None else FakeProvider(h)
    runner = PatchRunner(state, [], sleep=lambda s: None)
    result = runner.run(cfg, docker_inventory(h), list(findings), "20261218T020000Z-d0c1",
                        DockerTransport(h), provider, dry_run)
    return result, provider


def nginx_host(**kw):
    return DockerHost(installed={}, candidates={}, sources={}, **kw)


def openssl_docker_host(**kw):
    """The openssl host of the package tests, with the compose project too."""
    return DockerHost(installed={"openssl": "3.5.1-1", "libssl3t64:amd64": "3.5.1-1"},
                      candidates={"openssl": "3.5.7-1", "libssl3t64:amd64": "3.5.7-1"},
                      sources={"openssl": "openssl", "libssl3t64": "openssl"}, **kw)


def docker_calls(h, sub=None):
    return [c[4:] for c in h.calls if c[:4] == ["sudo", "-n", HELPER, "docker"]
            and (sub is None or c[4] == sub)]


def test_update_compose_service(state):
    h = nginx_host()
    result, provider = run_docker(state, h)
    assert result.status == "patched", result.reason
    assert result.reason == "updated web (nginx)"
    assert docker_calls(h, "pull") == [["pull", "compose", "web", "nginx"]]
    assert docker_calls(h, "up") == [["up", "compose", "web", "nginx"]]
    assert result.snapshot and provider.snaps  # one snapshot before the containers changed
    assert [i["label"] for i in result.docker_items] == ["web (nginx)"]
    assert h.containers["web-nginx-1"][3] == NEW and h.containers["web-db-1"][3] == DB
    # the packages were never touched
    assert not helper_calls(h, "update") and not helper_calls(h, "install")
    stored = state.patches("web01", 1)[0]
    assert stored["docker_items"][0]["containers"][0]["image_id"] == OLD


def test_dry_run_pulls_nothing(state):
    h = nginx_host()
    result, provider = run_docker(state, h, dry_run=True)
    assert result.status == "dry-run" and result.reason == "would update web (nginx)"
    assert docker_calls(h, "pull") == [] and docker_calls(h, "up") == []
    assert not provider.snaps


def test_not_listed_on_the_host(state):
    h = nginx_host(targets="APTWARDEN-TARGETS: 1\nAPTWARDEN-TARGET-PROBLEM: line 2 "
                           "compose web: /srv/web or a directory above it is not root-only\n")
    result, _ = run_docker(state, h)
    assert result.status == "nothing-to-do"
    assert result.reason == ("web (nginx): not listed in /etc/aptwarden/docker-targets "
                             "on the host")
    assert any("line 2 compose web: /srv/web or a directory above it is not root-only" in n
               for n in result.notes)
    assert docker_calls(h, "pull") == []


def test_update_off_leaves_containers_alone(state):
    h = nginx_host()
    result, _ = run_docker(state, h, docker_cfg={"update": False})
    assert result.status == "nothing-to-do" and docker_calls(h) == []


def test_failed_healthcheck_rolls_back_to_the_snapshot(state):
    h = nginx_host(break_on_update=True)
    result, provider = run_docker(state, h)
    assert result.status == "rolled-back", result.reason
    assert provider.rolled_back and docker_calls(h, "revert") == []


def test_without_snapshot_the_containers_are_reverted(state):
    h = nginx_host(break_on_update=True)
    result, _ = run_docker(state, h, provider=NoSnapshots())
    assert result.status == "rolled-back", result.reason
    assert docker_calls(h, "revert") == [["revert", "compose", "web", f"nginx={OLD}"]]
    assert h.containers["web-nginx-1"][3] == OLD
    assert "containers reverted to their previous images" in result.reason
    assert result.health_after and not result.unhealthy_after_rollback


def test_without_snapshot_and_manual_rollback_only_alerts(state):
    h = nginx_host(break_on_update=True)
    result, _ = run_docker(state, h, provider=NoSnapshots(), policy={"rollback": "manual"})
    assert result.status == "failed" and docker_calls(h, "revert") == []


def test_container_still_on_the_old_image_fails(state):
    h = nginx_host(stay_old=True)
    result, provider = run_docker(state, h)
    assert result.status == "rolled-back"
    assert "web/nginx: web-nginx-1 still runs the old image" in result.reason
    assert provider.rolled_back


def test_pull_failure_changes_nothing(state):
    h = nginx_host(pull_fails=True)
    result, provider = run_docker(state, h)
    assert result.status == "aborted" and "manifest unknown" in result.reason
    assert not provider.snaps and docker_calls(h, "up") == []


def test_old_helper_aborts(state):
    h = nginx_host(helper_version=4)
    result, _ = run_docker(state, h)
    assert result.status == "aborted" and "needs version 5" in result.reason


def test_packages_and_containers_in_one_run(state):
    h = openssl_docker_host()
    result, provider = run_docker(state, h, findings=[finding()])
    assert result.status == "patched", result.reason
    assert result.reason == "upgraded 2 packages; updated web (nginx)"
    assert len(provider.snaps) == 1
    pulls = [i for i, c in enumerate(h.calls) if c[3:5] == ["docker", "pull"]]
    installs = [i for i, c in enumerate(h.calls) if c[3:4] == ["install"]]
    ups = [i for i, c in enumerate(h.calls) if c[3:5] == ["docker", "up"]]
    assert pulls[0] < installs[0] < ups[0]  # pull before the snapshot, recreate after apt


def test_packages_and_containers_without_snapshot_reverts_only_containers(state):
    h = openssl_docker_host(healthy_after_install=False)
    result, _ = run_docker(state, h, findings=[finding()], provider=NoSnapshots(),
                           policy={"allow_without_snapshot": True})
    assert result.status == "failed"
    assert "packages not rolled back (no snapshot)" in result.reason
    assert docker_calls(h, "revert")


def single_host(**kw):
    h = nginx_host(targets="APTWARDEN-TARGETS: 1\nAPTWARDEN-TARGET: container app\n", **kw)
    h.containers = {"app": ("", "", "nginx:1.27", OLD)}
    return h


def test_update_a_single_container(state):
    h = single_host()
    result, _ = run_docker(state, h)
    assert result.status == "patched", result.reason
    assert result.reason == "updated app"
    run_id = result.run_id
    assert docker_calls(h, "pull") == [["pull", "container", "app"]]
    assert docker_calls(h, "up") == [["up", "container", "app", run_id]]
    assert result.docker_items[0]["applied"] is True
    # the kept container is no update candidate
    inv = docker_inventory(h)
    assert [c.name for c in inv.docker.updates()] == []
    assert any(c.backup for c in inv.docker.containers)


def test_single_container_reverted_without_snapshot(state):
    h = single_host(break_on_update=True)
    result, _ = run_docker(state, h, provider=NoSnapshots())
    assert result.status == "rolled-back", result.reason
    assert docker_calls(h, "revert") == [["revert", "container", "app", result.run_id]]
    assert h.containers == {"app": ("", "", "nginx:1.27", OLD)}


def test_single_container_put_back_by_the_helper_is_an_abort(state):
    h = single_host()
    h.up_fails = 2
    result, provider = run_docker(state, h)
    assert result.status == "aborted", result.reason
    assert result.reason == ("docker update of app refused, nothing changed: port is "
                             "already allocated; app was put back")
    assert result.docker_items[0]["applied"] is False and not result.docker_changed
    assert docker_calls(h, "revert") == [] and not provider.rolled_back


def test_single_container_failing_after_another_update_rolls_back(state):
    h = single_host()
    h.targets += "APTWARDEN-TARGET: container zeta\n"
    h.containers["zeta"] = ("", "", "nginx:1.27", OLD)
    real = DockerTransport.run

    def run(self, argv, timeout=None):
        if argv[4:6] == ["up", "container"] and argv[6] == "zeta":
            from aptwarden.transport import CommandResult
            self.h.calls.append(argv)
            return CommandResult(argv, 2, "", "zeta was started with --rm")
        return real(self, argv, timeout)

    DockerTransport.run = run
    try:
        result, _ = run_docker(state, h, provider=NoSnapshots())
    finally:
        DockerTransport.run = real
    assert result.status == "rolled-back", result.reason
    assert docker_calls(h, "revert") == [["revert", "container", "app", result.run_id]]


def test_a_lost_connection_during_up_still_reverts(state):
    h = single_host()
    h.up_lost = True
    result, _ = run_docker(state, h, provider=NoSnapshots())
    assert result.status == "rolled-back", result.reason
    assert "connection lost" in result.reason
    assert result.docker_items[0]["applied"] is True
    assert docker_calls(h, "revert") == [["revert", "container", "app", result.run_id]]
    assert h.containers == {"app": ("", "", "nginx:1.27", OLD)}


def test_containers_the_helper_would_refuse_are_skipped_before_the_snapshot(state):
    h = single_host()
    h.check_refuses = "app was started with --rm"
    result, provider = run_docker(state, h)
    assert result.status == "nothing-to-do"
    assert result.reason == "app: app was started with --rm"
    assert docker_calls(h, "check") == [["check", "container", "app"]]
    assert docker_calls(h, "pull") == [] and not provider.snaps


def test_a_failed_image_stays_blocked_after_many_runs(state):
    h = nginx_host(break_on_update=True)
    first, _ = run_docker(state, h, provider=NoSnapshots())
    assert first.status == "rolled-back"
    for i in range(120):  # a long history of runs with nothing to do
        state.save_patch(f"r{i:03d}", "web01", "nothing-to-do", f"2026-12-19T{i // 60:02d}:"
                         f"{i % 60:02d}:00+00:00", {"status": "nothing-to-do", "reason": ""})
    h.healthy = True
    h.calls.clear()
    again, _ = run_docker(state, h, provider=NoSnapshots())
    assert again.status == "nothing-to-do" and docker_calls(h, "pull") == []


def test_stopped_single_containers_are_skipped(state):
    h = single_host()
    listing = h.listing

    def stopped():
        return listing().replace('"state": "running"', '"state": "exited"')

    h.listing = stopped
    result, _ = run_docker(state, h)
    assert result.status == "nothing-to-do" and result.reason == "app: not running (exited)"


def test_parse_targets():
    t = docker.parse_targets(TARGETS + "APTWARDEN-TARGET: container vaultwarden\n"
                             "APTWARDEN-TARGET-PROBLEM: line 4 expected 'compose PROJECT "
                             "DIRECTORY' or 'container NAME'\n")
    assert t.compose == {"web": "/srv/web"} and t.containers == {"vaultwarden"}
    assert t.problems == ["line 4 expected 'compose PROJECT DIRECTORY' or 'container NAME'"]

    for bad in ("", "nope\n", TARGETS + "APTWARDEN-TARGET: compose Web /x\n",
                TARGETS + "APTWARDEN-TARGET: compose web relative\n"):
        with pytest.raises(docker.DockerListError):
            docker.parse_targets(bad)


# --- the helper's targets, pull, up and revert ---------------------------------------

def compose_helper(tmp_path, targets_text, *args, compose_ok=True, prepare=None,
                   inspect_name="/app nginx:1.27\n"):
    """Run the real helper's docker commands with a fake docker and a targets file in
    tmp_path. The fake reads its answers from files and logs "pwd: args"."""
    import subprocess
    from importlib import resources

    text = resources.files("aptwarden").joinpath("helper/aptwarden-helper").read_text()
    guard = '[ "$(id -u)" != 0 ]'
    helper = tmp_path / "aptwarden-helper"
    helper.write_text(text.replace(guard, "true"))
    root = tmp_path / "root"
    project = root / "srv" / "web"
    project.mkdir(parents=True, exist_ok=True)
    root.chmod(0o755)
    (project / "compose.yaml").write_text("services: {}\n")
    targets = root / "docker-targets"
    targets.write_text(targets_text)
    if prepare:
        prepare(root)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log = tmp_path / "docker.log"
    log.write_text("")
    data = tmp_path / "data"
    data.mkdir(exist_ok=True)
    (data / "compose-rc").write_text("0" if compose_ok else "1")
    (data / "inspect-name").write_text(inspect_name)
    fake = bin_dir / "docker"
    fake.write_text(f"""#!/bin/sh
printf '%s: %s\\n' "$(pwd)" "$*" >> '{log}'
case "$1 $2" in
    "compose version") exit "$(cat '{data}/compose-rc')" ;;
    "container ls") echo {"f" * 64} ;;
    "container inspect")
        case "$4" in
            *.Name*) cat '{data}/inspect-name' ;;
            *) echo nginx:1.27 ;;
        esac ;;
    "image inspect") echo "$5" ;;
esac
exit 0
""")
    fake.chmod(0o755)
    r = subprocess.run(["sh", str(helper), "docker", *args], capture_output=True, text=True,
                       env={"APTWARDEN_HELPER_TESTBIN": str(bin_dir),
                            "APTWARDEN_HELPER_TESTTARGETS": str(targets),
                            "APTWARDEN_HELPER_TESTTOP": str(root)})
    calls = [line.replace(str(project), "<project>") for line in log.read_text().splitlines()]
    return r, calls, project


def targets_line(project_dir="/srv/web"):
    return f"# what aptwarden may update\ncompose web {{root}}{project_dir}\ncontainer app\n"


def with_root(text, tmp_path):
    return text.replace("{root}", str(tmp_path / "root"))


def test_helper_targets(tmp_path):
    text = with_root(targets_line() + "compose Bad /x\nbogus\n", tmp_path)
    r, _, project = compose_helper(tmp_path, text, "targets")
    assert r.returncode == 0, r.stderr
    t = docker.parse_targets(r.stdout)
    assert t.compose == {"web": str(project)} and t.containers == {"app"}
    assert t.problems == [
        "line 4 expected 'compose PROJECT DIRECTORY' or 'container NAME'",
        "line 5 expected 'compose PROJECT DIRECTORY' or 'container NAME'"]


def writable_env(path):
    path.write_text("X=1\n")
    path.chmod(0o646)


@pytest.mark.parametrize("prepare, problem", [
    (lambda root: (root / "srv").chmod(0o777), "or a directory above it is not root-only"),
    (lambda root: (root / "srv" / "web" / "compose.yaml").chmod(0o666),
     "compose.yaml is not a root-only file"),
    (lambda root: writable_env(root / "srv" / "web" / ".env"),
     ".env is not a root-only file"),
    (lambda root: (root / "srv" / "web" / "compose.yaml").unlink(), "no compose file in"),
], ids=["writable-parent", "writable-compose-file", "writable-env", "no-compose-file"])
def test_helper_refuses_unsafe_projects(tmp_path, prepare, problem):
    text = with_root(targets_line(), tmp_path)
    r, _, _ = compose_helper(tmp_path, text, "targets", prepare=prepare)
    t = docker.parse_targets(r.stdout)
    assert t.compose == {} and len(t.problems) == 1 and problem in t.problems[0]
    r, calls, _ = compose_helper(tmp_path, text, "pull", "compose", "web", "nginx",
                                 prepare=prepare)
    assert r.returncode == 2 and problem in r.stderr
    assert not any("compose --project-name" in c for c in calls)


def test_helper_refuses_a_writable_targets_file(tmp_path):
    text = with_root(targets_line(), tmp_path)
    r, _, _ = compose_helper(tmp_path, text, "targets",
                             prepare=lambda root: (root / "docker-targets").chmod(0o666))
    assert docker.parse_targets(r.stdout).problems == [
        f"line 0 {tmp_path}/root/docker-targets is not a root-only file"]


def test_helper_without_targets_file(tmp_path):
    r, calls, _ = compose_helper(tmp_path, "", "targets",
                                 prepare=lambda root: (root / "docker-targets").unlink())
    assert r.stdout == "APTWARDEN-TARGETS: 1\n"
    r, calls, _ = compose_helper(tmp_path, "", "up", "compose", "web", "nginx",
                                 prepare=lambda root: (root / "docker-targets").unlink())
    assert r.returncode == 2 and "nothing may be updated" in r.stderr


def test_helper_pull_and_up(tmp_path):
    text = with_root(targets_line(), tmp_path)
    r, calls, _ = compose_helper(tmp_path, text, "pull", "compose", "web", "nginx", "db")
    assert r.returncode == 0, r.stderr
    assert calls[-1] == "<project>: compose --project-name web pull --quiet nginx db"
    r, calls, _ = compose_helper(tmp_path, text, "up", "compose", "web", "nginx")
    assert r.returncode == 0, r.stderr
    assert calls[-1] == ("<project>: compose --project-name web up --detach --no-build "
                         "--pull never --no-deps nginx")


@pytest.mark.parametrize("args, error", [
    (("pull", "compose", "other", "nginx"), "compose other is not listed"),
    (("pull", "compose", "web", "-d"), "invalid service: -d"),
    (("pull", "compose", "web"), "usage: docker pull compose PROJECT SERVICE"),
    (("up", "container", "app", "a/b"), "invalid token: a/b"),
    (("up", "container", "nope", "x"), "container nope is not listed"),
    (("pull", "container", "app", "x"), "usage: docker list|targets|check|pull|up|revert"),
    (("check", "container", "nope"), "container nope is not listed"),
    (("pull", "compose", "../etc", "x"), "invalid name: ../etc"),
    (("revert", "compose", "web", "nginx=sha256:abc"), "invalid image id"),
    (("revert", "compose", "web", "nginx=latest"), "invalid image id"),
    (("rm", "compose", "web"), "usage: docker list|targets|check|pull|up|revert"),
])
def test_helper_docker_refusals(tmp_path, args, error):
    r, calls, _ = compose_helper(tmp_path, with_root(targets_line(), tmp_path), *args)
    assert r.returncode == 2 and error in r.stderr, r.stderr
    assert not any("compose --project-name" in c or ": tag " in c for c in calls)


def test_helper_without_compose(tmp_path):
    r, _, _ = compose_helper(tmp_path, with_root(targets_line(), tmp_path), "up", "compose",
                             "web", "nginx", compose_ok=False)
    assert r.returncode == 3 and "docker compose not installed" in r.stderr


def test_helper_revert(tmp_path):
    image = "sha256:" + "1" * 64
    r, calls, _ = compose_helper(tmp_path, with_root(targets_line(), tmp_path), "revert",
                                 "compose", "web", f"nginx={image}")
    assert r.returncode == 0, r.stderr
    commands = [c.split(": ", 1)[1] for c in calls]
    assert ("container ls --all --quiet --no-trunc --filter label=com.docker.compose.project=web "
            "--filter label=com.docker.compose.service=nginx") in commands
    assert f"tag {image} nginx:1.27" in commands
    assert calls[-1] == ("<project>: compose --project-name web up --detach --no-build "
                         "--pull never --no-deps nginx")


def test_a_rolled_back_image_is_not_tried_again(state):
    # without a snapshot: the revert puts the old image back (the fake snapshot only
    # restores packages)
    h = nginx_host(break_on_update=True)
    result, _ = run_docker(state, h, provider=NoSnapshots())
    assert result.status == "rolled-back"
    h.healthy = True
    h.calls.clear()
    again, _ = run_docker(state, h, provider=NoSnapshots())
    assert again.status == "nothing-to-do" and docker_calls(h, "pull") == []
    assert any("not trying nginx:1.27 (sha256:bbbbbbbbbbbb…) again" in n for n in again.notes)


def test_a_newer_image_after_a_rollback_is_tried(state, monkeypatch):
    h = nginx_host(break_on_update=True)
    run_docker(state, h, provider=NoSnapshots())
    h.healthy, h.break_on_update = True, False
    newer = "sha256:" + "e" * 64
    real = docker.apply_digests
    monkeypatch.setattr(docker, "apply_digests", lambda inv, results: real(
        inv, {**results, "docker.io/library/nginx:1.27": newer}))
    h.images[NEW] = ["nginx@" + newer]
    again, _ = run_docker(state, h, provider=NoSnapshots())
    assert again.status == "patched", again.reason


def test_docker_updates_in_mails_status_page_and_history(make_config, capsys):
    from types import SimpleNamespace

    from aptwarden import cli, statuspage
    from aptwarden.notify import _patch_lines
    from tests.unit.test_statuspage import save_scan

    cfg = make_config(hosts=[{"name": "web01"}])
    state = State(cfg.state_dir / "state.db")
    state.start_run("r1", "report")
    save_scan(state, "web01")
    state.start_run("20261218T020000Z-d0c1", "patch")
    h = nginx_host()
    result, _ = run_docker(state, h)
    lines = _patch_lines(result)
    assert lines[0] == "web01: patched (updated web (nginx))"
    assert "  container web-nginx-1: nginx:1.27 -> sha256:bbbbbbbbbbbb…" in lines
    assert "web-nginx-1 <code>nginx:1.27</code> (container)" in statuspage.render(cfg, state)
    state.close()
    cli.cmd_patches(SimpleNamespace(host="web01", limit=5), cfg)
    assert "    container web-nginx-1 nginx:1.27" in capsys.readouterr().out


@pytest.mark.parametrize("inspect_name, error", [
    ("/app nginx:1.27\n", None),
    ("/app-other nginx:1.27\n", "no container named app"),
    ("/app nginx:1.27;id\n", "app: unexpected image reference nginx:1.27;id"),
    ("/app --config=/x\n", "app: unexpected image reference --config=/x"),
])
def test_helper_pull_container(tmp_path, inspect_name, error):
    r, calls, _ = compose_helper(tmp_path, with_root(targets_line(), tmp_path), "pull",
                                 "container", "app", inspect_name=inspect_name)
    pulls = [c for c in calls if ": pull " in c]
    if error is None:
        assert r.returncode == 0, r.stderr
        assert [c.split(": ", 1)[1] for c in pulls] == ["pull --quiet -- nginx:1.27"]
    else:
        assert r.returncode == 2 and error in r.stderr and pulls == []


def test_status_page_does_not_count_kept_containers(make_config):
    from aptwarden.state import HostRecord
    from aptwarden.statuspage import image_updates

    h = single_host()
    h.containers["app.aptw-run1"] = ("", "", "nginx:1.27", OLD)
    h.containers["app"] = ("", "", "nginx:1.27", NEW)
    inv = docker_inventory(h)
    h.images[NEW] = ["nginx@" + D_NEW]
    rec = HostRecord("r1", "web01", None, True, None, {"docker": inv.docker.summary()}, [],
                     "2026-12-18T10:00:00+00:00")
    assert image_updates(rec) == []
    assert [c["name"] for c in inv.docker.summary()["containers"] if c.get("backup")] == [
        "app.aptw-run1"]


def test_a_new_digest_for_the_same_image_needs_no_update(state):
    """The registry published a new index for the tag (e.g. another platform added):
    the pull only adds the digest to the image the container runs. Nothing to
    recreate, so no snapshot and no rollback."""
    h = nginx_host(same_image=True)
    result, provider = run_docker(state, h)
    assert result.status == "nothing-to-do", result.reason
    assert result.reason == "the containers already run the newest images"
    assert result.notes == ["web/nginx (web-nginx-1): already runs the newest nginx:1.27 (the "
                            "registry published a new digest for the same image)"]
    assert docker_calls(h, "pull") == [["pull", "compose", "web", "nginx"]]
    assert docker_calls(h, "up") == [] and not provider.snaps
    assert result.docker_items == [] and not result.alert


def test_a_new_digest_for_the_same_image_with_packages(state):
    h = openssl_docker_host(same_image=True)
    result, provider = run_docker(state, h, findings=[finding()])
    assert result.status == "patched", result.reason
    assert result.reason == "upgraded 2 packages"
    assert docker_calls(h, "up") == [] and result.docker_items == []
    assert any("already runs the newest nginx:1.27" in n for n in result.notes)
