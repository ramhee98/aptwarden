"""The helper's embedded program that recreates single containers, against a fake
Docker Engine API (in process, and once over a unix socket through the helper)."""

import copy
import json
import re
import socketserver
import subprocess
import threading
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler
from importlib import resources

import pytest

HELPER_TEXT = resources.files("aptwarden").joinpath("helper/aptwarden-helper").read_text()
OLD = "sha256:" + "1" * 64
NEW = "sha256:" + "2" * 64


def recreate_module():
    m = re.search(r"<<'PYTHON'\n(.*?)\nPYTHON\n", HELPER_TEXT, re.S)
    mod = types.ModuleType("aptwarden_recreate")
    exec(compile(m.group(1), "aptwarden-helper:recreate", "exec"), mod.__dict__)
    return mod


R = recreate_module()


def image(id_, env=("PATH=/usr/bin", "NGINX_VERSION=1.27"), cmd=("nginx", "-g", "daemon off;"),
          labels=None, volumes=None, ports=None):
    return {"Id": id_, "Config": {
        "Env": list(env), "Cmd": list(cmd), "Entrypoint": ["/docker-entrypoint.sh"],
        "WorkingDir": "", "User": "", "StopSignal": "SIGQUIT",
        "Labels": labels if labels is not None else {"maintainer": "nginx"},
        "Volumes": volumes, "ExposedPorts": ports if ports is not None else {"80/tcp": {}}}}


def container(name="app", image_id=OLD, ref="nginx:1.27", **over):
    cid = (name.encode().hex() * 64)[:64]
    c = {
        "Id": cid, "Name": "/" + name, "Image": image_id,
        "State": {"Running": True, "Status": "running"},
        "Config": {
            "Image": ref, "Hostname": cid[:12],
            "Env": ["PATH=/usr/bin", "NGINX_VERSION=1.27", "SECRET=x"],
            "Cmd": ["nginx", "-g", "daemon off;"], "Entrypoint": ["/docker-entrypoint.sh"],
            "WorkingDir": "", "User": "", "StopSignal": "SIGQUIT",
            "Labels": {"maintainer": "nginx", "mine": "yes"},
            "ExposedPorts": {"80/tcp": {}, "8443/tcp": {}}, "Volumes": None,
        },
        "HostConfig": {"NetworkMode": "frontend", "RestartPolicy": {"Name": "always"},
                       "Binds": ["/srv/app/conf:/etc/nginx/conf.d:ro"],
                       "PortBindings": {"80/tcp": [{"HostPort": "8080"}]},
                       "ContainerIDFile": "", "Links": None, "AutoRemove": False},
        "Mounts": [{"Type": "bind", "Source": "/srv/app/conf",
                    "Destination": "/etc/nginx/conf.d", "RW": False}],
        "NetworkSettings": {"Networks": {
            "frontend": {"Aliases": ["web", cid[:12]], "IPAMConfig": None,
                         "MacAddress": "02:42:ac:11:00:02"},
            "backend": {"Aliases": None, "IPAMConfig": {"IPv4Address": "172.30.0.5"},
                        "MacAddress": "02:42:ac:12:00:05"}}},
    }
    for key, value in over.items():
        target, _, field = key.partition("__")
        if field:
            c[target][field] = value
        else:
            c[key] = value
    return c


class FakeDocker:
    """Just enough of the Engine API, with state."""

    def __init__(self, containers=(), images=None, refs=None, fail=None, version=(1, 45)):
        self.containers = {c["Id"]: copy.deepcopy(c) for c in containers}
        self.images = images or {OLD: image(OLD), NEW: image(NEW, env=(
            "PATH=/usr/bin", "NGINX_VERSION=1.28"))}
        self.refs = refs or {"nginx:1.27": NEW}
        self.fail = fail or set()  # (method, path) that fail with 500
        self.version = version
        self.calls = []
        self.created = 0

    def find(self, key):
        for c in self.containers.values():
            if c["Name"] == "/" + key or c["Id"] == key:
                return c
        for c in self.containers.values():  # like Docker: an id prefix
            if c["Id"].startswith(key):
                return c
        raise R.NotFound(f"No such container: {key}")

    def call(self, method, url, body=None):
        path, _, query = url.partition("?")
        args = dict(urllib.parse.parse_qsl(query))
        self.calls.append((method, path, args, body))
        if (method, path) in self.fail or (method, path.split("/")[-1]) in self.fail:
            raise RuntimeError(f"{method} {path}: injected failure")
        parts = [urllib.parse.unquote(p) for p in path.strip("/").split("/")]
        if parts == ["version"]:
            return {"ApiVersion": "1.45"}
        if parts == ["containers", "json"]:
            return [{"Id": c["Id"], "Names": [c["Name"]],
                     "State": "running" if c["State"]["Running"] else "exited",
                     "HostConfig": {"NetworkMode": c["HostConfig"]["NetworkMode"]}}
                    for c in self.containers.values()]
        if parts[0] == "images":
            key = self.refs.get(parts[1], parts[1])
            if key not in self.images:
                raise R.NotFound("No such image")
            return self.images[key]
        if parts == ["containers", "create"]:
            if any(c["Name"] == "/" + args["name"] for c in self.containers.values()):
                raise RuntimeError("Conflict. The container name is already in use")
            self.created += 1
            cid = f"{self.created:064x}"
            nets = (body.get("NetworkingConfig") or {}).get("EndpointsConfig") or {}
            self.containers[cid] = {
                "Id": cid, "Name": "/" + args["name"], "Image": self.refs[body["Image"]],
                "State": {"Running": False, "Status": "created"},
                "Config": {k: v for k, v in body.items()
                           if k not in ("HostConfig", "NetworkingConfig")},
                "HostConfig": body["HostConfig"], "Mounts": [],
                "NetworkSettings": {"Networks": copy.deepcopy(nets)}}
            return {"Id": cid}
        if parts[0] == "networks":
            c = self.find(body["Container"])
            c["NetworkSettings"]["Networks"][parts[1]] = body["EndpointConfig"]
            return None
        c = self.find(parts[1])
        if method == "GET":
            return copy.deepcopy(c)
        if method == "DELETE":
            if c["State"]["Running"] and not args.get("force"):
                raise RuntimeError("cannot remove a running container")
            del self.containers[c["Id"]]
            return None
        action = parts[2]
        if action == "stop":
            c["State"] = {"Running": False, "Status": "exited"}
        elif action == "start":
            c["State"] = {"Running": True, "Status": "running"}
        elif action == "rename":
            c["Name"] = "/" + args["name"]
        elif action == "update":
            c["HostConfig"].update(body)
        return None

    def named(self, name):
        return [c for c in self.containers.values() if c["Name"] == "/" + name]


def api(fake):
    fake_api = types.SimpleNamespace(call=fake.call, version=fake.version)
    return fake_api


def test_create_body_keeps_what_was_given_and_leaves_image_defaults_to_the_new_image():
    c = container()
    body, networks = R.create_body(c, image(OLD), (1, 45))
    assert body["Image"] == "nginx:1.27"
    assert body["Env"] == ["SECRET=x"]  # PATH and NGINX_VERSION come from the new image
    assert "Cmd" not in body and "Entrypoint" not in body and "StopSignal" not in body
    assert body["Labels"] == {"mine": "yes"}
    assert body["ExposedPorts"] == {"8443/tcp": {}}
    assert "Hostname" not in body and "Volumes" not in body
    hc = body["HostConfig"]
    assert hc["RestartPolicy"] == {"Name": "always"} and "ContainerIDFile" not in hc
    assert hc["Binds"] == ["/srv/app/conf:/etc/nginx/conf.d:ro"]
    assert body["NetworkingConfig"] == {"EndpointsConfig": {"frontend": {
        "Aliases": ["web"], "MacAddress": "02:42:ac:11:00:02"}}}
    assert networks == {"backend": {"IPAMConfig": {"IPv4Address": "172.30.0.5"},
                                    "MacAddress": "02:42:ac:12:00:05"}}


def test_create_body_details():
    c = container(Config__Hostname="app.example.org")
    c["Config"]["Cmd"] = ["nginx", "-g", "daemon off;"]
    c["Config"]["Entrypoint"] = ["/bin/sh", "-c"]  # given: Cmd is not the image's then
    c["Mounts"].append({"Type": "volume", "Name": "f00d" * 16, "Destination": "/data",
                        "RW": True})
    c["HostConfig"]["Mounts"] = [{"Type": "volume", "Source": "named", "Target": "/named"}]
    c["Mounts"].append({"Type": "volume", "Name": "named", "Destination": "/named", "RW": True})
    body, _ = R.create_body(c, image(OLD), (1, 43))
    assert body["Entrypoint"] == ["/bin/sh", "-c"] and body["Cmd"] == ["nginx", "-g",
                                                                       "daemon off;"]
    assert body["Hostname"] == "app.example.org"
    # the anonymous volume keeps its data; the named mount is given already
    assert body["HostConfig"]["Binds"] == ["/srv/app/conf:/etc/nginx/conf.d:ro",
                                           "f00d" * 16 + ":/data"]
    assert "MacAddress" not in body["NetworkingConfig"]["EndpointsConfig"]["frontend"]
    host = container(HostConfig__NetworkMode="host")
    host["NetworkSettings"]["Networks"] = {"host": {}}
    body, networks = R.create_body(host, image(OLD), (1, 45))
    assert "NetworkingConfig" not in body and networks == {} and "Hostname" not in body
    default = container(HostConfig__NetworkMode="default")
    default["NetworkSettings"]["Networks"] = {"bridge": {"MacAddress": "02:42:ac:11:00:09"}}
    body, networks = R.create_body(default, image(OLD), (1, 45))
    assert list(body["NetworkingConfig"]["EndpointsConfig"]) == ["bridge"] and networks == {}


def test_up_recreates_and_keeps_the_old_container():
    fake = FakeDocker([container(), container("db", ref="postgres:16")])
    R.up(api(fake), "app", "20261218T020000Z-d0c1")
    new = fake.named("app")[0]
    old = fake.named("app.aptw-20261218T020000Z-d0c1")[0]
    assert new["Image"] == NEW and new["State"]["Running"]
    assert set(new["NetworkSettings"]["Networks"]) == {"frontend", "backend"}
    assert new["HostConfig"]["RestartPolicy"] == {"Name": "always"}
    assert old["Image"] == OLD and not old["State"]["Running"]
    assert old["HostConfig"]["RestartPolicy"] == {"Name": "no", "MaximumRetryCount": 0}
    stop = [c for c in fake.calls if c[1].endswith("/stop")]
    assert stop[0][2] == {"t": "10"}
    assert fake.named("db")[0]["State"]["Running"]  # untouched


def test_revert_puts_the_old_container_back():
    fake = FakeDocker([container()])
    R.up(api(fake), "app", "run1")
    R.revert(api(fake), "app", "run1")
    (back,) = fake.named("app")
    assert back["Image"] == OLD and back["State"]["Running"]
    assert back["HostConfig"]["RestartPolicy"] == {"Name": "always"}
    assert len(fake.containers) == 1


def test_a_failed_create_puts_the_old_container_back():
    fake = FakeDocker([container()], fail={("POST", "create")})
    with pytest.raises(R.Refused, match="injected failure; app was put back"):
        R.up(api(fake), "app", "run1")
    (back,) = fake.named("app")
    assert back["Image"] == OLD and back["State"]["Running"]
    assert back["HostConfig"]["RestartPolicy"] == {"Name": "always"}
    assert len(fake.containers) == 1


def test_a_failed_start_removes_the_new_container():
    fake = FakeDocker([container()])
    real = fake.call

    def call(method, url, body=None):
        if url.endswith("/start") and fake.created and "0001" in url:
            raise RuntimeError("port is already allocated")
        return real(method, url, body)

    with pytest.raises(R.Refused, match="port is already allocated; app was put back"):
        R.up(types.SimpleNamespace(call=call, version=(1, 45)), "app", "run1")
    (back,) = fake.named("app")
    assert back["Image"] == OLD and back["State"]["Running"] and len(fake.containers) == 1


def test_putting_back_can_fail():
    fake = FakeDocker([container()], fail={("POST", "create"), ("POST", "start")})
    with pytest.raises(R.Failed, match="putting app back failed"):
        R.up(api(fake), "app", "run1")


@pytest.mark.parametrize("over, error", [
    ({"Config__Labels": {"com.docker.compose.project": "web"}}, "managed by compose"),
    ({"HostConfig__AutoRemove": True}, "started with --rm"),
    ({"HostConfig__Links": ["/db:/app/db"]}, "legacy links"),
    ({"HostConfig__NetworkMode": "container:db"}, "network of another container"),
    ({"State": {"Running": False, "Status": "exited"}}, "app is not running"),
    ({"Image": NEW}, "already runs the current image"),
], ids=["compose", "rm", "links", "netns", "stopped", "current"])
def test_up_refuses(over, error):
    fake = FakeDocker([container(**over)])
    before = copy.deepcopy(fake.containers)
    with pytest.raises(R.Refused, match=error):
        R.up(api(fake), "app", "run1")
    assert fake.containers == before


def test_check_is_read_only():
    fake = FakeDocker([container()])
    assert R.check(api(fake), "app", "-")["Name"] == "/app"
    assert {m for m, *_ in fake.calls} == {"GET"}
    fake = FakeDocker([container(HostConfig__AutoRemove=True)])
    with pytest.raises(R.Refused, match="started with --rm"):
        R.check(api(fake), "app", "-")
    assert {m for m, *_ in fake.calls} == {"GET"}


def test_up_refuses_when_another_container_joins_its_namespace():
    sidecar = container("sidecar", HostConfig__NetworkMode="container:app")
    fake = FakeDocker([container(), sidecar])
    with pytest.raises(R.Refused, match="sidecar uses a namespace of app"):
        R.up(api(fake), "app", "run1")


def test_up_needs_the_exact_name():
    fake = FakeDocker([container()])
    prefix = fake.named("app")[0]["Id"][:6]
    with pytest.raises(R.Refused, match=f"no container named {prefix}"):
        R.up(api(fake), prefix, "run1")


def test_earlier_backups_are_removed_only_while_the_container_runs():
    fake = FakeDocker([container()])
    R.up(api(fake), "app", "run1")
    fake.refs["nginx:1.27"] = "sha256:" + "3" * 64
    fake.images[fake.refs["nginx:1.27"]] = image(fake.refs["nginx:1.27"])
    R.up(api(fake), "app", "run2")
    assert sorted(c["Name"] for c in fake.containers.values()) == ["/app", "/app.aptw-run2"]
    # a revert that failed half-way: the current one does not run
    fake.refs["nginx:1.27"] = "sha256:" + "4" * 64
    fake.images[fake.refs["nginx:1.27"]] = image(fake.refs["nginx:1.27"])
    fake.named("app")[0]["State"] = {"Running": True, "Status": "running",
                                    "Health": {"Status": "unhealthy"}}
    with pytest.raises(R.Refused, match="app.aptw-run2 from an earlier update is still there"):
        R.up(api(fake), "app", "run3")


def test_revert_without_the_kept_container():
    fake = FakeDocker([container()])
    with pytest.raises(R.Refused, match="app.aptw-run1 is gone"):
        R.revert(api(fake), "app", "run1")


# --- through the helper, over a unix socket ------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def _serve(self):
        fake = self.server.fake
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        url = re.sub(r"^/v1\.45", "", self.path)
        try:
            out = fake.call(self.command, url, body)
            status, raw = 200, json.dumps(out).encode() if out is not None else b""
        except R.NotFound as e:
            status, raw = 404, json.dumps({"message": str(e)}).encode()
        except RuntimeError as e:
            status, raw = 500, json.dumps({"message": str(e)}).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_DELETE = _serve

    def log_message(self, *args):
        pass


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        request, _ = super().get_request()
        return request, ("local", 0)


def test_helper_up_and_revert_over_the_socket(tmp_path):
    fake = FakeDocker([container()])
    sock = tmp_path / "docker.sock"
    server = UnixHTTPServer(str(sock), Handler)
    server.fake = fake
    threading.Thread(target=server.serve_forever, daemon=True).start()
    helper = tmp_path / "aptwarden-helper"
    helper.write_text(HELPER_TEXT.replace('[ "$(id -u)" != 0 ]', "true"))
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    (bin_dir / "docker").write_text("#!/bin/sh\nexit 0\n")  # only "command -v docker"
    (bin_dir / "docker").chmod(0o755)
    targets = tmp_path / "docker-targets"
    targets.write_text("container app\n")
    env = {"APTWARDEN_HELPER_TESTBIN": str(bin_dir), "APTWARDEN_HELPER_TESTTARGETS": str(targets),
           "APTWARDEN_HELPER_TESTTOP": str(tmp_path), "APTWARDEN_HELPER_TESTSOCKET": str(sock)}

    def helper_run(*args):
        return subprocess.run(["sh", str(helper), "docker", *args], capture_output=True,
                              text=True, env=env, timeout=60)

    try:
        r = helper_run("check", "container", "app")
        assert r.returncode == 0 and r.stdout == "", r.stderr
        r = helper_run("up", "container", "app", "run1")
        assert r.returncode == 0, r.stderr
        assert r.stdout == "APTWARDEN-RECREATED: app app.aptw-run1\n"
        assert fake.named("app")[0]["Image"] == NEW
        r = helper_run("revert", "container", "app", "run1")
        assert r.returncode == 0, r.stderr
        assert fake.named("app")[0]["Image"] == OLD and len(fake.containers) == 1
        r = helper_run("revert", "container", "app", "run1")
        assert r.returncode == 2 and "app.aptw-run1 is gone" in r.stderr
        r = helper_run("up", "container", "app", "../x")
        assert r.returncode == 2 and "invalid token" in r.stderr
        r = helper_run("up", "container", "other", "run1")
        assert r.returncode == 2 and "container other is not listed" in r.stderr
    finally:
        server.shutdown()
        server.server_close()
