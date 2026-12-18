"""Docker containers on a host: which image each one runs, and whether the
registry has a newer image for the same tag.

The Docker socket amounts to root, so the inventory goes through the helper
(``docker list``, helper version 5). It prints selected fields only, one JSON
object per container (``C``) and per image (``I``); never a container's
environment, which often holds passwords. Everything from the host is
validated like the package inventory: a host that lies about its containers
must not get control characters into terminals, logs and mails, nor make the
central host query arbitrary URLs.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime

from aptwarden.log import safe
from aptwarden.transport import Transport, TransportError

log = logging.getLogger(__name__)

PROTOCOL = "1"
MAX_CONTAINERS = 1000
MAX_PROBLEMS = 5

DEFAULT_REGISTRY = "docker.io"

# distribution/reference: a path component, a tag and a digest. A registry is the
# first component if it has a "." or ":" or is "localhost".
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_PATH = re.compile(rf"{_COMPONENT}(?:/{_COMPONENT})*")
_REGISTRY = re.compile(r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
                       r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)(?::[0-9]{1,5})?")
_TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_IMAGE_ID = re.compile(r"(sha256:)?[0-9a-f]{64}")

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
# what Config.Image may hold: a reference as given to docker run, or an image id
_IMAGE_TEXT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,511}")
_STATES = frozenset({"created", "running", "paused", "restarting", "removing", "exited",
                     "dead"})
_HEALTH = frozenset({"starting", "healthy", "unhealthy", "none"})
_RESTART = frozenset({"", "no", "always", "unless-stopped", "on-failure"})
# compose validates project names this way; service names are looser
_PROJECT = re.compile(r"[a-z0-9][a-z0-9_-]{0,254}")
_SERVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}")
_PLATFORM = re.compile(r"[a-z0-9_.-]{0,32}")

# Update states of a container's image
CURRENT = "current"  # the registry's digest for the tag is the one the container runs
AVAILABLE = "available"  # the registry has another image for the tag
PINNED = "pinned"  # referenced by digest: nothing newer by definition
LOCAL = "local"  # the image has no registry digest (built or loaded on the host)
UNCHECKED = "unchecked"  # not checked (offline, disabled, registry not allowed, ...)
ERROR = "error"  # the registry could not be asked


@dataclass(frozen=True)
class ImageRef:
    registry: str  # docker.io, ghcr.io, registry.example.org:5000
    repository: str  # library/nginx
    tag: str | None = None
    digest: str | None = None

    @property
    def name(self) -> str:
        return f"{self.registry}/{self.repository}"

    def __str__(self) -> str:
        text = self.name
        if self.tag:
            text += f":{self.tag}"
        if self.digest:
            text += f"@{self.digest}"
        return text


def parse_ref(text: str) -> ImageRef:
    """Normalise a reference as Docker does: ``nginx`` is
    ``docker.io/library/nginx:latest``. ValueError for anything else, e.g. an
    image id."""
    if _IMAGE_ID.fullmatch(text):
        raise ValueError(f"{text[:19]}… is an image id, not a reference")
    rest, digest = text, None
    if "@" in rest:
        rest, _, digest = rest.partition("@")
        if not DIGEST.fullmatch(digest):
            raise ValueError(f"unsupported digest in {text!r}")
    registry = DEFAULT_REGISTRY
    first, slash, remainder = rest.partition("/")
    if slash and ("." in first or ":" in first or first == "localhost"):
        if not _REGISTRY.fullmatch(first):
            raise ValueError(f"invalid registry in {text!r}")
        registry, rest = first.lower(), remainder
    tag = None
    path, colon, maybe_tag = rest.rpartition(":")
    if colon and "/" not in maybe_tag:
        if not _TAG.fullmatch(maybe_tag):
            raise ValueError(f"invalid tag in {text!r}")
        rest, tag = path, maybe_tag
    if not _PATH.fullmatch(rest) or len(rest) > 255:
        raise ValueError(f"invalid repository in {text!r}")
    if registry in ("index.docker.io", "registry-1.docker.io"):
        registry = DEFAULT_REGISTRY
    if registry == DEFAULT_REGISTRY and "/" not in rest:
        rest = f"library/{rest}"
    if tag is None and digest is None:
        tag = "latest"
    return ImageRef(registry, rest, tag, digest)


@dataclass
class Image:
    id: str
    repo_tags: list[str] = field(default_factory=list)
    repo_digests: list[str] = field(default_factory=list)
    os: str = ""
    arch: str = ""

    def digests(self, name: str) -> set[str]:
        """Registry digests of this image for the repository ``name``
        (``docker.io/library/nginx``)."""
        found = set()
        for entry in self.repo_digests:
            try:
                ref = parse_ref(entry)
            except ValueError:
                continue
            if ref.digest and ref.name == name:
                found.add(ref.digest)
        return found


@dataclass
class Container:
    name: str
    image: str  # Config.Image: the reference it was created from, as given
    image_id: str
    state: str
    health: str | None = None
    restart: str = ""
    project: str = ""  # compose project and service, if compose created it
    service: str = ""
    update: str = UNCHECKED
    update_note: str = ""
    latest_digest: str | None = None  # the registry's digest for the tag, if asked
    uptime: int | None = None  # seconds since its last start, when listed

    @property
    def ref(self) -> ImageRef | None:
        try:
            return parse_ref(self.image)
        except ValueError:
            return None

    @property
    def label(self) -> str:
        return f"{self.project}/{self.service} ({self.name})" if self.project else self.name

    @property
    def backup(self) -> bool:
        """Kept by an update of a single container (NAME.aptw-RUN), for a revert."""
        return BACKUP_NAME.fullmatch(self.name) is not None and not self.project


BACKUP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.aptw-[A-Za-z0-9-]{1,40}")


@dataclass
class DockerInventory:
    containers: list[Container] = field(default_factory=list)
    images: dict[str, Image] = field(default_factory=dict)
    error: str | None = None  # the inventory failed as a whole
    problems: list[str] = field(default_factory=list)  # lines skipped as invalid
    listed: int = 0  # containers docker listed before inspecting them

    def updates(self) -> list[Container]:
        return [c for c in self.containers if c.update == AVAILABLE and not c.backup]

    def summary(self) -> dict:
        d: dict = {"containers": [_container_summary(c) for c in self.containers],
                   "updates": len(self.updates())}
        if self.error:
            d["error"] = self.error
        if self.problems:
            d["problems"] = self.problems
        return d

    def notes(self) -> list[str]:
        """For the host's notes in reports, mails and the status page."""
        if self.error:
            return [f"docker inventory failed: {self.error}"]
        notes = [f"docker: {p}" for p in self.problems]
        if len(self.containers) < self.listed:
            notes.append(f"docker: {self.listed - len(self.containers)} of {self.listed} "
                         "containers could not be inspected (removed meanwhile?)")
        if updates := self.updates():
            names = ", ".join(f"{c.label}: {c.image}" for c in updates[:10])
            more = f" and {len(updates) - 10} more" if len(updates) > 10 else ""
            count = "1 container" if len(updates) == 1 else f"{len(updates)} containers"
            notes.append(f"docker: newer image for {count} ({names}{more})")
        failed: dict[str, list[str]] = {}
        for c in self.containers:
            if c.update in (ERROR, UNCHECKED) and c.update_note:
                failed.setdefault(c.update_note, []).append(c.image)
        for reason, images in sorted(failed.items()):
            unique = sorted(set(images))
            notes.append(f"docker: update check not possible for {', '.join(unique[:5])}"
                         f"{' and more' if len(unique) > 5 else ''}: {reason}")
        return notes


def _container_summary(c: Container) -> dict:
    d = asdict(c)
    if c.backup:
        d["backup"] = True  # kept by an update for a revert, no update candidate
    for key in ("health", "latest_digest", "uptime"):
        if d[key] is None:
            del d[key]
    for key in ("project", "service", "update_note", "restart"):
        if not d[key]:
            del d[key]
    return d


class DockerListError(Exception):
    pass


def _str(obj: dict, key: str, pattern: re.Pattern | frozenset | None = None,
         allow_empty: bool = False) -> str:
    value = obj.get(key)
    if value is None and allow_empty:  # e.g. a label the container does not have
        return ""
    if not isinstance(value, str):
        raise ValueError(f"{key} is not a string")
    if value == "" and allow_empty:
        return value
    ok = (value in pattern if isinstance(pattern, frozenset)
          else pattern.fullmatch(value) if pattern is not None else True)
    if not ok:
        raise ValueError(f"invalid {key} {safe(value[:80])!r}")
    return value


def _container(obj: dict) -> Container:
    name = _str(obj, "name")
    name = name.removeprefix("/")
    if not _NAME.fullmatch(name):
        raise ValueError(f"invalid name {safe(name[:80])!r}")
    health = obj.get("health")
    if health is not None and (not isinstance(health, str) or health not in _HEALTH):
        raise ValueError("invalid health")
    return Container(
        name=name,
        image=_str(obj, "image", _IMAGE_TEXT),
        image_id=_str(obj, "image_id", DIGEST),
        state=_str(obj, "state", _STATES),
        health=health,
        restart=_str(obj, "restart", _RESTART, allow_empty=True),
        project=_str(obj, "project", _PROJECT, allow_empty=True),
        service=_str(obj, "service", _SERVICE, allow_empty=True),
    )


def _strings(obj: dict, key: str) -> list[str]:
    value = obj.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > 100 or not all(
            isinstance(v, str) and _IMAGE_TEXT.fullmatch(v) for v in value):
        raise ValueError(f"invalid {key}")
    return value


def _image(obj: dict) -> Image:
    return Image(id=_str(obj, "id", DIGEST), repo_tags=_strings(obj, "repo_tags"),
                 repo_digests=_strings(obj, "repo_digests"),
                 os=_str(obj, "os", _PLATFORM, allow_empty=True),
                 arch=_str(obj, "arch", _PLATFORM, allow_empty=True))


_HEADER = re.compile(r"APTWARDEN-DOCKER: (\d+) containers=(\d+)(?: now=(\S+))?")
# RFC 3339 as Docker writes it (nanoseconds), "0001-01-01T00:00:00Z" if never started
_TIME = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d{1,9})?(Z|[+-]\d\d:\d\d)")
# a container counts as up only after running this long without a restart: right
# after a start, one that crashes in a loop looks like any other
MIN_UPTIME = 10


def _time(text: object) -> datetime | None:
    m = _TIME.fullmatch(text) if isinstance(text, str) else None
    if m is None:
        return None
    t = datetime.fromisoformat(m.group(1) + m.group(2).replace("Z", "+00:00"))
    return t if t.year > 1 else None


def parse_list(text: str) -> DockerInventory:
    """Parse the helper's ``docker list``. Invalid lines are skipped and named in
    ``problems``; output that is not from the helper raises DockerListError."""
    lines = text.splitlines()
    header = _HEADER.fullmatch(lines[0].strip()) if lines else None
    if header is None:
        raise DockerListError("unexpected output from the helper's docker list")
    if header.group(1) != PROTOCOL:
        raise DockerListError(f"unsupported docker list format {header.group(1)}")
    inv = DockerInventory(listed=int(header.group(2)))
    now = _time(header.group(3))
    if inv.listed > MAX_CONTAINERS:
        raise DockerListError(f"{inv.listed} containers, at most {MAX_CONTAINERS} supported")
    skipped = 0
    for lineno, line in enumerate(lines[1:], 2):
        kind, _, payload = line.partition(" ")
        if not line.strip():
            continue
        try:
            if kind not in ("C", "I"):
                raise ValueError("unknown line")
            obj = json.loads(payload)
            if not isinstance(obj, dict):
                raise ValueError("not an object")
            if kind == "C":
                if len(inv.containers) >= MAX_CONTAINERS:
                    raise ValueError("too many containers")
                c = _container(obj)
                started = _time(obj.get("started"))
                if now and started and c.state == "running":
                    c.uptime = max(0, int((now - started).total_seconds()))
                inv.containers.append(c)
            else:
                image = _image(obj)
                inv.images[image.id] = image
        except (ValueError, json.JSONDecodeError) as e:
            skipped += 1
            if len(inv.problems) < MAX_PROBLEMS:
                inv.problems.append(f"skipped invalid docker list line {lineno}: {safe(e)}")
    if skipped > MAX_PROBLEMS:
        inv.problems.append(f"{skipped - MAX_PROBLEMS} more invalid lines skipped")
    inv.containers.sort(key=lambda c: (c.project, c.service, c.name))
    return inv


def collect(t: Transport, helper: str) -> DockerInventory:
    """The host's containers through the helper. Never raises: a failure becomes the
    inventory's ``error``, the package scan of the host goes on."""
    from aptwarden.patch.runner import explain_helper_failure

    try:
        r = t.run(["sudo", "-n", helper, "docker", "list"], timeout=120)
        if r.returncode == 3 and "docker not installed" in r.stderr:
            return DockerInventory(error="docker is not installed on the host")
        if not r.ok:
            # an old helper refuses the unknown command; say which version is needed
            version = t.run(["sudo", "-n", helper, "version"], timeout=30)
            if problem := explain_helper_failure(version, helper, "docker"):
                return DockerInventory(error=problem)
            tail = (r.stderr or r.stdout).strip()[-300:] or "no output"
            return DockerInventory(error=safe(f"helper docker list exited {r.returncode}: "
                                              f"{tail}"))
        inv = parse_list(r.stdout)
    except (TransportError, DockerListError) as e:
        return DockerInventory(error=safe(e))
    log.info("docker inventory collected",
             extra={"host": t.host, "containers": len(inv.containers)})
    return inv


_SELECTOR = re.compile(r"(?P<project>[a-z0-9][a-z0-9_-]*)"
                       r"/(?P<service>\*|[A-Za-z0-9][A-Za-z0-9_.-]*)")


def select(inv: DockerInventory, selector: str) -> list[Container]:
    """The containers a selector names: ``name`` (a container), ``project/service``
    or ``project/*`` (compose)."""
    if m := _SELECTOR.fullmatch(selector):
        return [c for c in inv.containers if c.project == m["project"]
                and (m["service"] == "*" or c.service == m["service"])]
    return [c for c in inv.containers if c.name == selector]


def healthy(c: Container) -> bool:
    """Running for MIN_UPTIME seconds at least, and healthy if the container has a
    healthcheck."""
    return c.state == "running" and c.health in (None, "healthy", "none") \
        and (c.uptime is None or c.uptime >= MIN_UPTIME)


def starting(c: Container) -> bool:
    """Running, its Docker healthcheck has not answered yet."""
    return c.state == "running" and c.health == "starting"


def health_detail(c: Container) -> str:
    detail = f"{c.name} {c.state}" + (f", {c.health}" if c.health else "")
    if c.state == "running" and c.uptime is not None and c.uptime < MIN_UPTIME:
        detail += f" for {c.uptime}s only"
    return detail


def classify(inv: DockerInventory, allowed_registries: set[str]) -> dict[str, ImageRef]:
    """Settle what needs no registry and mark the rest for a check. Returns the
    references to ask the registry for, by their text."""
    wanted: dict[str, ImageRef] = {}
    for c in inv.containers:
        c.update, c.update_note, c.latest_digest = UNCHECKED, "", None
        ref = c.ref
        if ref is None:
            c.update_note = "not a registry reference (an image id?)"
            continue
        if ref.digest:
            c.update = PINNED
            continue
        image = inv.images.get(c.image_id)
        if image is None or not image.digests(ref.name):
            c.update = LOCAL
            continue
        if ref.registry not in allowed_registries:
            c.update_note = f"registry {ref.registry} is not in docker.registries"
            continue
        wanted[str(ref)] = ref
    return wanted


def apply_digests(inv: DockerInventory, results: dict[str, str | Exception]) -> None:
    """Set the update state of the containers ``classify`` left for the registry."""
    for c in inv.containers:
        ref = c.ref
        if ref is None or str(ref) not in results or c.update != UNCHECKED or c.update_note:
            continue
        result = results[str(ref)]
        if isinstance(result, Exception):
            c.update, c.update_note = ERROR, safe(result)
            continue
        c.latest_digest = result
        image = inv.images.get(c.image_id)
        local = image.digests(ref.name) if image else set()
        c.update = CURRENT if result in local else AVAILABLE


# --- updates ------------------------------------------------------------------------

TARGETS_FILE = "/etc/aptwarden/docker-targets"
_TARGET = re.compile(r"APTWARDEN-TARGET: (compose (?P<project>[a-z0-9][a-z0-9_-]{0,254}) "
                     r"(?P<dir>/[A-Za-z0-9/._-]{0,4095})|container "
                     r"(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{0,254}))")


@dataclass
class Targets:
    """What the host's own allowlist (``docker targets``) allows to update."""
    compose: dict[str, str] = field(default_factory=dict)  # project -> directory
    containers: set[str] = field(default_factory=set)
    problems: list[str] = field(default_factory=list)


def parse_targets(text: str) -> Targets:
    lines = text.splitlines()
    if not lines or lines[0].strip() != "APTWARDEN-TARGETS: 1":
        raise DockerListError("unexpected output from the helper's docker targets")
    targets = Targets()
    for line in lines[1:]:
        if m := _TARGET.fullmatch(line.strip()):
            if m["project"]:
                targets.compose[m["project"]] = m["dir"]
            else:
                targets.containers.add(m["name"])
        elif line.startswith("APTWARDEN-TARGET-PROBLEM: "):
            if len(targets.problems) < MAX_PROBLEMS:
                targets.problems.append(safe(line.removeprefix("APTWARDEN-TARGET-PROBLEM: ")
                                             [:300]))
        elif line.strip():
            raise DockerListError("unexpected output from the helper's docker targets")
    return targets


@dataclass
class UpdateTarget:
    """One compose project (some of its services) or one single container to update."""
    kind: str  # compose | container
    name: str  # project or container name
    containers: list[Container] = field(default_factory=list)  # as before the update
    skipped: str = ""  # why it is not updated

    @property
    def services(self) -> list[str]:
        return sorted({c.service for c in self.containers})

    @property
    def label(self) -> str:
        if self.kind == "compose":
            return f"{self.name} ({', '.join(self.services)})"
        return self.name

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "label": self.label,
                "containers": [{"name": c.name, "service": c.service, "image": c.image,
                                "image_id": c.image_id, "latest_digest": c.latest_digest}
                               for c in self.containers],
                **({"skipped": self.skipped} if self.skipped else {})}


def plan_updates(inv: DockerInventory) -> list[UpdateTarget]:
    """The containers with a newer image for their tag, grouped: a compose project
    with the services to update, or a single container."""
    targets: dict[tuple[str, str], UpdateTarget] = {}
    for c in inv.updates():
        key = ("compose", c.project) if c.project else ("container", c.name)
        targets.setdefault(key, UpdateTarget(*key)).containers.append(c)
    return [targets[k] for k in sorted(targets)]


def allow(planned: list[UpdateTarget], allowed: Targets) -> None:
    """Mark what the host's allowlist does not allow (``skipped``)."""
    for t in planned:
        listed = t.name in (allowed.compose if t.kind == "compose" else allowed.containers)
        if not listed:
            t.skipped = f"not listed in {TARGETS_FILE} on the host"


def _runs_digest(c: Container, inv: DockerInventory) -> bool:
    """The image the container runs carries the registry digest it was planned for."""
    image = inv.images.get(c.image_id)
    ref = c.ref
    return bool(c.latest_digest and image and ref
                and c.latest_digest in image.digests(ref.name))


def drop_current(targets: list[UpdateTarget], inv: DockerInventory
                 ) -> tuple[list[UpdateTarget], list[str]]:
    """After the pull: leave out the containers whose own image now carries the new
    digest. The registry had published a new digest for the image they already run
    (e.g. a new index of a multi-platform image); recreating them would change
    nothing. ``inv`` is the inventory after the pull. Returns (targets still to
    update, notes)."""
    now = {c.name: c for c in inv.containers}
    remaining, notes = [], []
    for t in targets:
        keep = []
        for c in t.containers:
            current = now.get(c.name)
            if current is not None and current.image_id == c.image_id \
                    and _runs_digest(c, inv):
                notes.append(f"{c.label}: already runs the newest {c.image} (the registry "
                             "published a new digest for the same image)")
            else:
                keep.append(c)
        if keep:
            remaining.append(replace(t, containers=keep))
    return remaining, notes


def verify_updated(targets: list[UpdateTarget], inv: DockerInventory) -> tuple[list[str],
                                                                               list[str]]:
    """After the update: every updated container runs a new image of its repository.
    Returns (problems, notes); a problem fails the update."""
    problems, notes = [], []
    for t in targets:
        for old in t.containers:
            if t.kind == "compose":
                now = [c for c in inv.containers
                       if c.project == t.name and c.service == old.service]
            else:
                now = [c for c in inv.containers if c.name == old.name]
            what = f"{t.name}/{old.service}" if t.kind == "compose" else old.name
            if not now:
                problems.append(f"{what}: no container after the update")
                continue
            ref = old.ref
            for c in now:
                image = inv.images.get(c.image_id)
                digests = image.digests(ref.name) if image and ref else set()
                if c.image_id == old.image_id and _runs_digest(old, inv):
                    notes.append(f"{what}: {c.name} already ran the newest image")
                elif c.image_id == old.image_id:
                    problems.append(f"{what}: {c.name} still runs the old image")
                elif not digests:
                    problems.append(f"{what}: {c.name} runs an image without a registry "
                                    "digest")
                elif old.latest_digest and old.latest_digest not in digests:
                    notes.append(f"{what}: the registry had a newer image again by the "
                                 "time it was pulled")
    return problems, sorted(set(notes))
