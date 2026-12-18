import hashlib
import json
import os
import re
import subprocess
from dataclasses import replace
from importlib import resources

import pytest

from aptwarden import docker
from aptwarden.cache import Cache
from aptwarden.docker import ImageRef, parse_list, parse_ref
from aptwarden.docker.registry import RegistryClient, RegistryError, parse_challenge
from aptwarden.runner import Runner
from tests.conftest import FakeFactory, FakeHttp, FakeTransport, Response, debian_host_commands

D_OLD = "sha256:" + "a" * 64
D_NEW = "sha256:" + "b" * 64
D_APP = "sha256:" + "c" * 64
IMG_NGINX = "sha256:" + "1" * 64
IMG_APP = "sha256:" + "2" * 64
IMG_DB = "sha256:" + "3" * 64
IMG_LOCAL = "sha256:" + "4" * 64


def container(name, image, image_id, **kw):
    return {"id": "f" * 64, "name": "/" + name, "image": image, "image_id": image_id,
            "state": "running", "health": None, "restart": "unless-stopped",
            "project": "", "service": "", **kw}


def image(image_id, digests=(), tags=()):
    return {"id": image_id, "repo_tags": list(tags), "repo_digests": list(digests),
            "os": "linux", "arch": "amd64"}


def listing(containers, images, listed=None) -> str:
    lines = [f"APTWARDEN-DOCKER: 1 containers={len(containers) if listed is None else listed}"]
    lines += ["C " + json.dumps(c) for c in containers]
    lines += ["I " + json.dumps(i) for i in images]
    return "\n".join(lines) + "\n"


LISTING = listing(
    [container("web-nginx-1", "nginx:1.27", IMG_NGINX, project="web", service="nginx",
               health="healthy"),
     container("app", "ghcr.io/example/app:latest", IMG_APP),
     container("db", "postgres@sha256:" + "d" * 64, IMG_DB),
     container("tool", "mytool:dev", IMG_LOCAL, state="exited", restart="no")],
    [image(IMG_NGINX, ["nginx@" + D_OLD], ["nginx:1.27"]),
     image(IMG_APP, ["ghcr.io/example/app@" + D_APP], ["ghcr.io/example/app:latest"]),
     image(IMG_DB, ["postgres@sha256:" + "d" * 64]),
     image(IMG_LOCAL, [], ["mytool:dev"])])


@pytest.mark.parametrize("text, expected", [
    ("nginx", ImageRef("docker.io", "library/nginx", "latest")),
    ("nginx:1.27", ImageRef("docker.io", "library/nginx", "1.27")),
    ("library/nginx:1.27", ImageRef("docker.io", "library/nginx", "1.27")),
    ("docker.io/nginx", ImageRef("docker.io", "library/nginx", "latest")),
    ("index.docker.io/library/nginx", ImageRef("docker.io", "library/nginx", "latest")),
    ("grafana/grafana:11.0.0", ImageRef("docker.io", "grafana/grafana", "11.0.0")),
    ("ghcr.io/example/app", ImageRef("ghcr.io", "example/app", "latest")),
    ("registry.example.org:5000/team/app:v1.2",
     ImageRef("registry.example.org:5000", "team/app", "v1.2")),
    ("localhost/app:dev", ImageRef("localhost", "app", "dev")),
    ("nginx@sha256:" + "d" * 64, ImageRef("docker.io", "library/nginx", None, "sha256:" + "d" * 64)),
    ("nginx:1.27@sha256:" + "d" * 64,
     ImageRef("docker.io", "library/nginx", "1.27", "sha256:" + "d" * 64)),
])
def test_parse_ref(text, expected):
    assert parse_ref(text) == expected


@pytest.mark.parametrize("text", [
    "sha256:" + "1" * 64, "1" * 64,  # image ids
    "NGINX", "nginx:", "nginx:-bad", "nginx@sha256:short", "ghcr.io/", "a//b",
    "nginx:1.27?x=1", "nginx/../../v2", "evil.example/a#frag", "",
])
def test_parse_ref_refuses(text):
    with pytest.raises(ValueError):
        parse_ref(text)


def test_parse_list():
    inv = parse_list(LISTING)
    assert not inv.problems and inv.listed == 4
    assert [c.name for c in inv.containers] == ["app", "db", "tool", "web-nginx-1"]
    web = inv.containers[-1]
    assert (web.project, web.service, web.health, web.label) == (
        "web", "nginx", "healthy", "web/nginx (web-nginx-1)")
    assert inv.images[IMG_NGINX].digests("docker.io/library/nginx") == {D_OLD}
    assert inv.images[IMG_NGINX].digests("docker.io/library/httpd") == set()


def test_parse_list_skips_invalid_lines():
    bad = [container("ok", "nginx", IMG_NGINX),
           container("evil\x1b[2J", "nginx", IMG_NGINX),
           container("x", "nginx", "not-an-id"),
           container("y", "nginx", IMG_NGINX, state="sleeping"),
           container("z", "nginx", IMG_NGINX, project="Bad Project")]
    text = listing(bad, [image(IMG_NGINX)]) + "C {not json\nX {}\n"
    inv = parse_list(text)
    assert [c.name for c in inv.containers] == ["ok"]
    assert len(inv.problems) == 5 + 1  # 5 named, then a count
    assert all("\x1b" not in p for p in inv.problems)
    assert "more invalid lines skipped" in inv.problems[-1]


@pytest.mark.parametrize("text", ["", "hello\n", "APTWARDEN-DOCKER: 2 containers=0\n",
                                  f"APTWARDEN-DOCKER: 1 containers={docker.MAX_CONTAINERS + 1}"])
def test_parse_list_refuses_foreign_output(text):
    with pytest.raises(docker.DockerListError):
        parse_list(text)


def test_gone_containers_are_noted():
    inv = parse_list(listing([container("a", "nginx", IMG_NGINX)], [], listed=3))
    assert "2 of 3 containers could not be inspected (removed meanwhile?)" in " ".join(inv.notes())


def test_classify_and_apply_digests():
    inv = parse_list(LISTING + "C " + json.dumps(
        container("mirror", "registry.example.org/x/y:1", IMG_APP)) + "\n")
    inv.images[IMG_APP].repo_digests.append("registry.example.org/x/y@" + D_APP)
    wanted = docker.classify(inv, {"docker.io", "ghcr.io"})
    assert sorted(wanted) == ["docker.io/library/nginx:1.27", "ghcr.io/example/app:latest"]
    docker.apply_digests(inv, {"docker.io/library/nginx:1.27": D_NEW,
                               "ghcr.io/example/app:latest": RegistryError("rate limited")})
    by_name = {c.name: c for c in inv.containers}
    assert by_name["web-nginx-1"].update == docker.AVAILABLE
    assert by_name["web-nginx-1"].latest_digest == D_NEW
    assert by_name["app"].update == docker.ERROR and by_name["app"].update_note == "rate limited"
    assert by_name["db"].update == docker.PINNED
    assert by_name["tool"].update == docker.LOCAL
    assert by_name["mirror"].update == docker.UNCHECKED
    notes = inv.notes()
    assert "docker: newer image for 1 container (web/nginx (web-nginx-1): nginx:1.27)" in notes
    assert "docker: update check not possible for ghcr.io/example/app:latest: rate limited" \
        in notes
    assert any("registry registry.example.org is not in docker.registries" in n for n in notes)
    summary = inv.summary()
    assert summary["updates"] == 1
    assert {c["name"]: c["update"] for c in summary["containers"]}["db"] == "pinned"


def test_current_image():
    inv = parse_list(LISTING)
    docker.classify(inv, {"docker.io"})
    docker.apply_digests(inv, {"docker.io/library/nginx:1.27": D_OLD})
    assert next(c for c in inv.containers if c.name == "web-nginx-1").update == docker.CURRENT
    assert not inv.updates()


# --- the helper --------------------------------------------------------------

def run_helper(tmp_path, *args, docker_script=None):
    text = resources.files("aptwarden").joinpath("helper/aptwarden-helper").read_text()
    guard = '[ "$(id -u)" != 0 ]'
    assert guard in text
    helper = tmp_path / "aptwarden-helper"
    helper.write_text(text.replace(guard, "true"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    if docker_script is not None:
        fake = bin_dir / "docker"
        fake.write_text(docker_script)
        fake.chmod(0o755)
    # PATH of the helper itself has no docker on the test machine
    return subprocess.run(["sh", str(helper), *args], capture_output=True, text=True,
                          env={"APTWARDEN_HELPER_TESTBIN": str(bin_dir)})


def fake_docker(tmp_path, ids, image_ids, *, ls_rc=0):
    """A docker that answers like the real one, with fixed objects; logs its calls.
    Its answers are read from files: nothing is interpolated into the script, so odd
    test data (ids with ";" and the like) can never run as a command."""
    log = tmp_path / "docker.log"
    log.write_text("")
    data = tmp_path / "docker-data"
    data.mkdir(exist_ok=True)
    (data / "ls").write_text("".join(f"{i}\n" for i in ids.split()))
    (data / "containers").write_text("".join(f'C {{"id": "{i}"}}\n' for i in ids.split()))
    (data / "image-ids").write_text("".join(f"{i}\n" for i in image_ids.split()))
    (data / "images").write_text("".join(f'I {{"id": "{i}"}}\n' for i in image_ids.split()))
    return log, f"""#!/bin/sh
printf '%s\\n' "$*" >> '{log}'
case "$1 $2" in
    "container ls") cat '{data}/ls'; exit {int(ls_rc)} ;;
    "container inspect")
        case "$4" in
            '{{{{.Image}}}}') cat '{data}/image-ids' ;;
            *) cat '{data}/containers' ;;
        esac ;;
    "image inspect") cat '{data}/images' ;;
esac
"""


def test_helper_docker_list(tmp_path):
    ids = "a" * 64 + "\n" + "b" * 64
    log, script = fake_docker(tmp_path, ids, f"{IMG_NGINX} {IMG_NGINX} {IMG_APP}")
    r = run_helper(tmp_path, "docker", "list", docker_script=script)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert re.fullmatch(r"APTWARDEN-DOCKER: 1 containers=2 now=\d{4}-\d\d-\d\dT[\d:]{8}Z",
                        lines[0])
    calls = log.read_text().splitlines()
    assert calls[0] == "container ls --all --quiet --no-trunc"
    assert calls[1].startswith("container inspect --format C {")
    assert calls[1].endswith(" " + " ".join(ids.split()))
    assert calls[2].startswith("container inspect --format {{.Image}} ")
    # each image once
    assert calls[3].startswith("image inspect --format I {")
    assert calls[3].endswith(f" {IMG_NGINX} {IMG_APP}")
    # never the environment, labels only the two compose ones, never whole objects
    for call in calls:
        assert "Env" not in call
        for whole in ("json .Config.Labels}}", "json .Config}}", "json .}}", "json .State}}"):
            assert whole not in call


def test_helper_formats_are_json_templates():
    text = resources.files("aptwarden").joinpath("helper/aptwarden-helper").read_text()
    formats = {line.split("=", 1)[0]: line.split("=", 1)[1].strip("'")
               for line in text.splitlines()
               if line.startswith("DOCKER_") and "_FORMAT=" in line}
    assert set(formats) == {"DOCKER_CONTAINER_FORMAT", "DOCKER_IMAGE_FORMAT"}
    for fmt in formats.values():
        # every value goes through the template's json function or is null
        rendered = re.sub(r"\{\{with [^}]+\}\}\{\{json [^}]+\}\}\{\{else\}\}null\{\{end\}\}",
                          "null", fmt)
        rendered = re.sub(r"\{\{json [^}]+\}\}", '"x"', rendered)
        assert "{{" not in rendered, rendered
        assert isinstance(json.loads(rendered), dict)
        # optional keys never by plain field access, which fails on docker's maps
        assert ".State.Health" not in fmt


def test_helper_docker_list_without_containers(tmp_path):
    _, script = fake_docker(tmp_path, "", "")
    r = run_helper(tmp_path, "docker", "list", docker_script=script)
    assert r.returncode == 0 and r.stdout.startswith("APTWARDEN-DOCKER: 1 containers=0 now=")
    assert parse_list(r.stdout).containers == []


@pytest.mark.parametrize("args", [("docker",), ("docker", "ps"), ("docker", "list", "-a"),
                                  ("docker", "run", "alpine")])
def test_helper_docker_refuses_other_commands(tmp_path, args):
    log, script = fake_docker(tmp_path, "", "")
    r = run_helper(tmp_path, *args, docker_script=script)
    assert r.returncode == 2 and "usage: docker list" in r.stderr
    assert log.read_text() == ""


# The helper's PATH is fixed: on a machine with Docker (GitHub's Ubuntu runners) the
# real one would answer, and a test must never talk to a real Docker.
REAL_DOCKER = any(os.path.exists(f"{d}/docker") for d in ("/usr/sbin", "/usr/bin", "/sbin",
                                                          "/bin"))


@pytest.mark.skipif(REAL_DOCKER, reason="docker is installed on this machine")
def test_helper_docker_not_installed(tmp_path):
    r = run_helper(tmp_path, "docker", "list")
    assert r.returncode == 3 and "docker not installed" in r.stderr


def test_helper_docker_refuses_odd_ids(tmp_path):
    _, script = fake_docker(tmp_path, "abc;def", "")
    r = run_helper(tmp_path, "docker", "list", docker_script=script)
    assert r.returncode == 2 and "unexpected container id" in r.stderr


def test_helper_docker_ls_failure(tmp_path):
    _, script = fake_docker(tmp_path, "", "", ls_rc=1)
    r = run_helper(tmp_path, "docker", "list", docker_script=script)
    assert r.returncode == 1 and "docker container ls failed" in r.stderr


# --- collect -------------------------------------------------------------------

HELPER = "/usr/local/lib/aptwarden/aptwarden-helper"


def test_collect():
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, LISTING, "")})
    inv = docker.collect(t, HELPER)
    assert inv.error is None and len(inv.containers) == 4


def test_collect_with_an_old_helper():
    t = FakeTransport("h", {
        ("sudo", "-n", HELPER, "docker", "list"):
            (2, "", "aptwarden-helper: unknown command: docker (version|...)"),
        ("sudo", "-n", HELPER, "version"): (0, "aptwarden-helper 4\n", "")})
    inv = docker.collect(t, HELPER)
    assert "outdated helper (aptwarden-helper 4; the Docker inventory needs version 5" \
        in inv.error
    assert inv.notes() == [f"docker inventory failed: {inv.error}"]


def test_collect_without_docker():
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"):
                            (3, "", "docker not installed\n")})
    assert docker.collect(t, HELPER).error == "docker is not installed on the host"


def test_collect_with_garbage():
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, "hi\x1b\n", "")})
    assert "unexpected output" in docker.collect(t, HELPER).error


# --- registry ------------------------------------------------------------------

HUB = "https://registry-1.docker.io/v2/library/nginx/manifests/1.27"
TOKEN = ("https://auth.docker.io/token?service=registry.docker.io"
         "&scope=repository%3Alibrary%2Fnginx%3Apull")
CHALLENGE = ('Bearer realm="https://auth.docker.io/token",service="registry.docker.io",'
             'scope="repository:library/nginx:pull"')


def hub(digest=D_NEW, challenge=CHALLENGE):
    def head(headers, data):
        if headers.get("Authorization") != "Bearer t0k":
            return Response(401, headers={"www-authenticate": challenge})
        return Response(200, headers={"docker-content-digest": digest})
    return FakeHttp({("HEAD", HUB): head,
                     ("GET", TOKEN): Response(200, json.dumps({"token": "t0k"}).encode())})


NGINX = parse_ref("nginx:1.27")


def test_registry_anonymous_token():
    http = hub()
    client = RegistryClient(http, ["docker.io"])
    assert client.digest(NGINX) == D_NEW
    assert [c[0] for c in http.calls] == ["HEAD", "GET", "HEAD"]
    assert "application/vnd.oci.image.index.v1+json" in http.calls[0][2]["Accept"]
    client.digest(NGINX)  # the token is reused
    assert http.urls("GET") == [TOKEN]


def test_registry_refuses_foreign_token_services():
    http = hub(challenge='Bearer realm="https://169.254.169.254/latest",service="x"')
    with pytest.raises(RegistryError, match="token service '169.254.169.254' is not allowed"):
        RegistryClient(http, ["docker.io"]).digest(NGINX)
    http = hub(challenge='Bearer realm="http://auth.docker.io/token",service="x"')
    with pytest.raises(RegistryError, match="not allowed"):
        RegistryClient(http, ["docker.io"]).digest(NGINX)
    assert http.urls("GET") == []


def test_registry_never_follows_redirects():
    http = hub()
    RegistryClient(http, ["docker.io"]).digest(NGINX)
    assert http.redirects is False  # the last request; every one goes through _request
    http = hub()
    seen = []
    real = http.request

    def request(method, url, **kw):
        seen.append(kw.get("redirects"))
        return real(method, url, **kw)

    http.request = request
    RegistryClient(http, ["docker.io"]).digest(NGINX)
    assert seen == [False, False, False]


def test_registry_refuses_registries_not_listed():
    http = FakeHttp({})
    with pytest.raises(RegistryError, match="not in docker.registries"):
        RegistryClient(http, ["ghcr.io"]).digest(NGINX)
    assert http.calls == []


@pytest.mark.parametrize("status, message", [
    (404, "not found in the registry"), (403, "needs credentials"), (429, "rate limited"),
    (500, "HTTP 500"), (307, "redirected \\(HTTP 307\\); aptwarden does not follow")])
def test_registry_errors(status, message):
    http = FakeHttp({("HEAD", "https://ghcr.io/v2/example/app/manifests/latest"):
                     Response(status)})
    with pytest.raises(RegistryError, match=message):
        RegistryClient(http, ["ghcr.io"]).digest(parse_ref("ghcr.io/example/app"))


def test_registry_basic_auth_means_private():
    http = FakeHttp({("HEAD", "https://ghcr.io/v2/example/app/manifests/latest"):
                     Response(401, headers={"www-authenticate": 'Basic realm="x"'})})
    with pytest.raises(RegistryError, match="needs credentials"):
        RegistryClient(http, ["ghcr.io"]).digest(parse_ref("ghcr.io/example/app"))


def test_registry_without_digest_header_hashes_the_manifest():
    url = "https://quay.io/v2/example/app/manifests/v1"
    body = b'{"schemaVersion": 2}'
    http = FakeHttp({("HEAD", url): Response(200), ("GET", url): Response(200, body)})
    assert RegistryClient(http, ["quay.io"]).digest(parse_ref("quay.io/example/app:v1")) == \
        "sha256:" + hashlib.sha256(body).hexdigest()


def test_registry_refuses_odd_digests():
    http = hub(digest="sha256:../../etc")
    with pytest.raises(RegistryError, match="no usable digest"):
        RegistryClient(http, ["docker.io"]).digest(NGINX)


def test_registry_cache(tmp_path):
    cache = Cache(tmp_path / "cache.db")
    now = [1000.0]
    http = hub()
    client = RegistryClient(http, ["docker.io"], cache, ttl=3600, clock=lambda: now[0])
    assert client.digests([NGINX]) == {str(NGINX): D_NEW}
    calls = len(http.calls)
    assert RegistryClient(http, ["docker.io"], cache, ttl=3600,
                          clock=lambda: now[0]).digests([NGINX]) == {str(NGINX): D_NEW}
    assert len(http.calls) == calls  # from the cache
    now[0] += 3601
    RegistryClient(http, ["docker.io"], cache, ttl=3600, clock=lambda: now[0]).digests([NGINX])
    assert len(http.calls) > calls
    cache.close()


def test_registry_errors_are_results_not_exceptions():
    http = FakeHttp({("HEAD", HUB): Response(500)})
    result = RegistryClient(http, ["docker.io"]).digests([NGINX])
    assert isinstance(result[str(NGINX)], RegistryError)


def test_parse_challenge():
    assert parse_challenge(CHALLENGE) == ("bearer", {
        "realm": "https://auth.docker.io/token", "service": "registry.docker.io",
        "scope": "repository:library/nginx:pull"})


# --- a report run ------------------------------------------------------------------

def test_report_with_docker(make_config, monkeypatch):
    from aptwarden.sources import debian_tracker

    monkeypatch.setattr(debian_tracker, "MIN_SOURCE_PACKAGES", 1)
    from tests.conftest import fixture_json, json_response
    from tests.unit.test_runner import KEV, TRACKER

    cfg = make_config(
        hosts=[{"name": "web01", "docker": {"enabled": True}}, {"name": "db01"}],
        sources={"osv": {"enabled": False}}, enrich={"cvss": {"enabled": False}},
        docker={"registries": ["docker.io"]})
    assert cfg.hosts[0].docker == {"enabled": True, "check_updates": True, "update": False}
    assert cfg.hosts[1].docker == {"enabled": False, "check_updates": True, "update": False}
    tracker = json.dumps(fixture_json("tracker-trixie-subset.json.gz")).encode()
    http = hub()
    http.routes[("GET", TRACKER)] = Response(200, tracker)
    http.routes[("GET", KEV)] = json_response({"vulnerabilities": [
        {"cveID": "CVE-2026-24061", "dateAdded": "2026-01-27"}]})
    commands = debian_host_commands()
    web = FakeTransport("web01", {**commands, ("sudo", "-n", HELPER, "docker", "list"):
                                  (0, LISTING, "")})
    db = FakeTransport("db01", dict(commands))
    runner = Runner(cfg, http=http, transports=FakeFactory({"web01": web, "db01": db}))
    run = runner.report(cfg.hosts, notify=False)
    assert run.status == "ok"
    rec = {r.host: r for r in run.hosts}
    assert "docker: newer image for 1 container (web/nginx (web-nginx-1): nginx:1.27)" \
        in rec["web01"].warnings
    assert any("ghcr.io is not in docker.registries" in w for w in rec["web01"].warnings)
    assert "docker" not in rec["db01"].summary
    assert not any(c[:4] == ["sudo", "-n", HELPER, "docker"] for c in db.calls)
    # stored for the status page
    from aptwarden import statuspage

    stored = runner.state.latest("web01")
    assert statuspage.image_updates(stored) == ["web-nginx-1"]
    st = statuspage.collect(cfg, runner.state)
    data = statuspage.status_json(st)
    assert data["image_updates"] == 1
    assert {h["name"]: h["image_updates"] for h in data["hosts_detail"]} == {
        "web01": 1, "db01": None}
    assert "1 image update" in statuspage.render(cfg, runner.state, st=st)
    runner.close()


def test_report_with_docker_offline_asks_no_registry(make_config):
    cfg = make_config(hosts=[{"name": "web01", "docker": {"enabled": True}}],
                      docker={"registries": ["docker.io"]})
    runner = Runner(cfg, offline=True, http=FakeHttp({}))
    inv = parse_list(LISTING)
    from aptwarden.models import HostInventory

    host_inv = HostInventory("web01", "debian", "13", "trixie", "13.1", "amd64", [], docker=inv)
    runner.check_images(cfg.hosts, [host_inv])
    assert {c.update for c in inv.containers} <= {docker.UNCHECKED, docker.PINNED, docker.LOCAL}
    runner.close()


# --- the docker healthcheck ------------------------------------------------------------

def test_select():
    inv = parse_list(LISTING + "C " + json.dumps(
        container("web-db-1", "postgres:16", IMG_DB, project="web", service="db")) + "\n")
    assert [c.name for c in docker.select(inv, "app")] == ["app"]
    assert [c.name for c in docker.select(inv, "web/nginx")] == ["web-nginx-1"]
    assert sorted(c.name for c in docker.select(inv, "web/*")) == ["web-db-1", "web-nginx-1"]
    assert docker.select(inv, "web/missing") == [] and docker.select(inv, "nope") == []


def health_config(make_config, check):
    cfg = make_config(hosts=[{"name": "h", "healthchecks": [check]}])
    return cfg.hosts[0].healthchecks[0]


@pytest.mark.parametrize("selector, ok, detail", [
    ("web/nginx", True, ""),
    ("web/*", True, ""),
    ("app", True, ""),
    ("tool", False, "tool exited"),
    ("web/missing", False, "no such container"),
])
def test_docker_healthcheck(make_config, selector, ok, detail):
    from aptwarden import health

    check = health_config(make_config, {"docker": selector})
    assert check["helper"] == HELPER
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, LISTING, "")})
    result = health.run_check(check, t)
    assert (result.ok, result.detail) == (ok, detail)
    assert str(result).startswith(f"docker {selector}: ")


@pytest.mark.parametrize("state, health_status, ok", [
    ("running", "healthy", True), ("running", None, True), ("running", "starting", False),
    ("running", "unhealthy", False), ("restarting", None, False), ("paused", None, False)])
def test_docker_healthcheck_states(make_config, state, health_status, ok):
    from aptwarden import health

    text = listing([container("c", "nginx", IMG_NGINX, state=state, health=health_status)], [])
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, text, "")})
    result = health.run_check(health_config(make_config, {"docker": "c"}), t)
    assert result.ok is ok
    assert result.starting is (health_status == "starting")
    if not ok:
        assert result.detail == f"c {state}" + (f", {health_status}" if health_status else "")


def test_a_starting_container_with_a_failing_one_is_no_reason_to_wait(make_config):
    from aptwarden import health

    text = listing([container("a", "nginx", IMG_NGINX, health="starting"),
                    container("b", "nginx", IMG_NGINX, state="exited")], [])
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, text, "")})
    assert health.run_check(health_config(make_config, {"docker": "a"}), t).starting
    # one of them failed for good: waiting longer would not help
    text = listing([container("a", "nginx", IMG_NGINX, health="starting", project="p",
                              service="a"),
                    container("b", "nginx", IMG_NGINX, state="exited", project="p",
                              service="b")], [])
    t = FakeTransport("h", {("sudo", "-n", HELPER, "docker", "list"): (0, text, "")})
    result = health.run_check(health_config(make_config, {"docker": "p/*"}), t)
    assert not result.ok and not result.starting


@pytest.mark.parametrize("answers, retries, starting, calls, ok", [
    # an image whose healthcheck answers every minute: waited for, up to `starting`
    (["starting"] * 12 + ["ok"], 6, 300, 13, True),
    (["starting"] * 100, 6, 60, 1 + 6 + 12, False),
    # any other failure ends after the retries
    (["failed"] * 100, 6, 300, 7, False),
    (["starting"] * 3 + ["failed"] * 100, 6, 300, 7, False),
    (["starting"] * 12 + ["ok"], 6, 0, 7, False),
])
def test_wait_healthy_waits_for_starting_containers(monkeypatch, answers, retries, starting,
                                                    calls, ok):
    from aptwarden import health

    seen = []

    def run_all(checks, transport):
        answer = answers[min(len(seen), len(answers) - 1)]
        seen.append(answer)
        return [health.CheckResult("docker web/*", answer == "ok", answer,
                                   starting=answer == "starting"),
                health.CheckResult("tcp x:80", True)]

    monkeypatch.setattr(health, "run_all", run_all)
    results = health.wait_healthy([{}], FakeTransport("h", {}), grace=10, retries=retries,
                                  interval=5, starting=starting, sleep=lambda s: None)
    assert len(seen) == calls
    assert all(r.ok for r in results) is ok


def test_verify_accepts_a_container_that_already_ran_the_newest_image():
    old = parse_list(listing([container("app", "nginx:1.27", IMG_NGINX)],
                             [image(IMG_NGINX, digests=["nginx@" + D_OLD])]))
    target = docker.UpdateTarget("container", "app", [replace(old.containers[0],
                                                              latest_digest=D_NEW)])
    same = parse_list(listing([container("app", "nginx:1.27", IMG_NGINX)],
                              [image(IMG_NGINX, digests=["nginx@" + D_OLD])]))
    assert docker.verify_updated([target], same)[0] == ["app: app still runs the old image"]
    both = parse_list(listing([container("app", "nginx:1.27", IMG_NGINX)],
                              [image(IMG_NGINX, digests=["nginx@" + D_OLD, "nginx@" + D_NEW])]))
    assert docker.verify_updated([target], both) == ([], ["app: app already ran the newest image"])
    remaining, notes = docker.drop_current([target], both)
    assert remaining == [] and notes == [
        "app: already runs the newest nginx:1.27 (the registry published a new digest for "
        "the same image)"]
    assert docker.drop_current([target], same) == ([target], [])


def test_docker_healthcheck_with_an_old_helper(make_config):
    from aptwarden import health

    t = FakeTransport("h", {
        ("sudo", "-n", HELPER, "docker", "list"): (2, "", "unknown command: docker"),
        ("sudo", "-n", HELPER, "version"): (0, "aptwarden-helper 4\n", "")})
    result = health.run_check(health_config(make_config, {"docker": "web/nginx"}), t)
    assert not result.ok and "needs version 5" in result.detail


@pytest.mark.parametrize("bad", ["Web/nginx", "web/", "/x", "-x", "a b", "web/ngi nx"])
def test_docker_healthcheck_selector_is_validated(make_config, bad):
    from aptwarden.config import ConfigError

    with pytest.raises(ConfigError):
        make_config(hosts=[{"name": "h", "healthchecks": [{"docker": bad}]}])


def test_uptime_and_crash_loops():
    def listing(state, started):
        return ("APTWARDEN-DOCKER: 1 containers=1 now=2026-12-18T09:40:00Z\n" + "C " + json.dumps({
            "id": "f" * 64, "name": "/app", "image": "nginx:1.27", "image_id": "sha256:" + "1" * 64,
            "state": state, "started": started, "health": None, "restart": "always",
            "project": None, "service": None}) + "\n")

    (c,) = docker.parse_list(listing("running", "2026-12-18T09:39:57.123456789Z")).containers
    assert c.uptime == 3 and not docker.healthy(c)  # the fraction is cut off
    assert docker.health_detail(c) == "app running for 3s only"
    (c,) = docker.parse_list(listing("running", "2026-12-18T09:39:50Z")).containers
    assert c.uptime == 10 and docker.healthy(c)
    (c,) = docker.parse_list(listing("exited", "2026-12-18T09:39:50Z")).containers
    assert c.uptime is None and not docker.healthy(c)
    assert docker.health_detail(c) == "app exited"
    for started in ("0001-01-01T00:00:00Z", "garbage", None):
        (c,) = docker.parse_list(listing("running", started)).containers
        assert c.uptime is None and docker.healthy(c)
    # helper output without "now" (a copy of helper 5 from before)
    old = listing("running", "2026-12-18T09:39:59Z").replace(" now=2026-12-18T09:40:00Z", "")
    (c,) = docker.parse_list(old).containers
    assert c.uptime is None and docker.healthy(c)
