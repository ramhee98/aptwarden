"""The digest a registry serves for an image tag, from the central host.

aptwarden asks with ``HEAD /v2/<repository>/manifests/<tag>`` (Docker Hub does not
count HEAD requests against its pull limit) and reads ``Docker-Content-Digest``.
Public images need an anonymous bearer token: the registry names the token
service in ``WWW-Authenticate``. Only registries in ``docker.registries`` are
asked, over HTTPS, and token services only on those hosts (plus the known
separate ones of Docker Hub and GitLab): the references come from the hosts, and
a host must not make the central host request arbitrary URLs.

Digests are cached in cache.db for ``docker.check_interval``.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

from aptwarden.cache import Cache
from aptwarden.docker import DEFAULT_REGISTRY, DIGEST, ImageRef
from aptwarden.http import HttpClient, HttpError

log = logging.getLogger(__name__)

DEFAULT_REGISTRIES = ["docker.io", "ghcr.io", "quay.io", "lscr.io", "gcr.io",
                      "mcr.microsoft.com", "public.ecr.aws", "registry.gitlab.com"]
# Where a registry's API is, if not on its own name.
API_HOSTS = {DEFAULT_REGISTRY: "registry-1.docker.io"}
# Token services on another host than the registry.
AUTH_HOSTS = {DEFAULT_REGISTRY: {"auth.docker.io"}, "registry.gitlab.com": {"gitlab.com"}}

ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
MAX_MANIFEST = 4 * 2**20
WORKERS = 4

_CHALLENGE = re.compile(r'(\w+)="([^"]*)"')


class RegistryError(Exception):
    pass


def parse_challenge(header: str) -> tuple[str, dict[str, str]]:
    """``Bearer realm="...",service="..."`` -> ("bearer", {realm, service, ...})."""
    scheme, _, params = header.strip().partition(" ")
    return scheme.lower(), dict(_CHALLENGE.findall(params))


class RegistryClient:
    def __init__(self, http: HttpClient, registries: list[str], cache: Cache | None = None,
                 ttl: float = 6 * 3600, clock=time.time):
        self.http = http
        self.registries = {r.lower() for r in registries}
        self.cache = cache
        self.ttl = ttl
        self.clock = clock
        self._tokens: dict[tuple[str, str, str], str] = {}
        self._lock = threading.Lock()
        if cache is not None:
            cache.db.execute("CREATE TABLE IF NOT EXISTS docker_digests ("
                             "ref TEXT PRIMARY KEY, digest TEXT NOT NULL, checked_at REAL)")
            cache.db.commit()

    def allowed(self, registry: str) -> bool:
        return registry in self.registries

    def digests(self, refs: list[ImageRef]) -> dict[str, str | Exception]:
        """{str(ref): digest or the error} for every reference."""
        results: dict[str, str | Exception] = {}
        todo = []
        now = self.clock()
        for ref in refs:
            cached = self._cached(str(ref), now)
            if cached:
                results[str(ref)] = cached
            else:
                todo.append(ref)
        if todo:
            # the cache's sqlite connection stays in this thread
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                fetched = list(pool.map(self._fetch_or_error, todo))
            for ref, result in zip(todo, fetched, strict=True):
                results[str(ref)] = result
                if isinstance(result, str):
                    self._store(str(ref), result, now)
                else:
                    log.warning("registry check failed",
                                extra={"ref": str(ref), "error": str(result)})
        return results

    def _cached(self, key: str, now: float) -> str | None:
        if self.cache is None:
            return None
        row = self.cache.db.execute("SELECT digest, checked_at FROM docker_digests "
                                    "WHERE ref = ?", (key,)).fetchone()
        if row and row[1] is not None and now - row[1] < self.ttl:
            return row[0]
        return None

    def _store(self, key: str, digest: str, now: float) -> None:
        if self.cache is None:
            return
        self.cache.db.execute(
            "INSERT INTO docker_digests (ref, digest, checked_at) VALUES (?, ?, ?) "
            "ON CONFLICT(ref) DO UPDATE SET digest = excluded.digest, "
            "checked_at = excluded.checked_at", (key, digest, now))
        self.cache.db.commit()

    def _fetch_or_error(self, ref: ImageRef) -> str | Exception:
        try:
            return self.digest(ref)
        except RegistryError as e:
            return e
        except Exception as e:  # noqa: BLE001 - one odd registry must not stop the run
            log.exception("registry check crashed", extra={"ref": str(ref)})
            return RegistryError(f"unexpected error: {type(e).__name__}")

    def digest(self, ref: ImageRef) -> str:
        """The digest the registry serves for the reference's tag."""
        if not self.allowed(ref.registry):
            raise RegistryError(f"registry {ref.registry} is not in docker.registries")
        if ref.tag is None:
            raise RegistryError("no tag to check")
        host = API_HOSTS.get(ref.registry, ref.registry)
        # every part is validated by parse_ref: no "?", "#", ".." or "/" in the tag
        url = f"https://{host}/v2/{ref.repository}/manifests/{ref.tag}"
        resp = self._request("HEAD", url, None)
        if resp.status == 401:
            token = self._token(ref, resp.headers.get("www-authenticate", ""))
            resp = self._request("HEAD", url, token)
            if resp.status == 200 and not resp.headers.get("docker-content-digest"):
                resp = self._request("GET", url, token)
        elif resp.status == 200 and not resp.headers.get("docker-content-digest"):
            resp = self._request("GET", url, None)
        if resp.status in (401, 403):
            raise RegistryError("the registry needs credentials (private image?)")
        if 300 <= resp.status < 400:
            raise RegistryError(f"the registry redirected (HTTP {resp.status}); aptwarden "
                                "does not follow registry redirects")
        if resp.status == 404:
            raise RegistryError("not found in the registry (tag removed?)")
        if resp.status == 429:
            raise RegistryError("rate limited by the registry")
        if resp.status != 200:
            raise RegistryError(f"registry answered HTTP {resp.status}")
        digest = resp.headers.get("docker-content-digest", "").strip()
        if not digest and resp.body:
            if len(resp.body) > MAX_MANIFEST:
                raise RegistryError("manifest too large")
            digest = "sha256:" + hashlib.sha256(resp.body).hexdigest()
        if not DIGEST.fullmatch(digest):
            raise RegistryError("the registry sent no usable digest")
        return digest

    def _request(self, method: str, url: str, token: str | None):
        headers = {"Accept": ACCEPT}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            # never to another host with the token: only the allowed registries are asked
            return self.http.request(method, url, headers=headers, retries=1, redirects=False)
        except HttpError as e:
            raise RegistryError(str(e)) from None

    def _token(self, ref: ImageRef, header: str) -> str:
        scheme, params = parse_challenge(header)
        if scheme != "bearer":
            raise RegistryError("the registry needs credentials (private image?)")
        realm = params.get("realm", "")
        parts = urllib.parse.urlsplit(realm)
        realm_host = (parts.hostname or "").lower()
        if parts.port:
            realm_host += f":{parts.port}"
        allowed_hosts = self.registries | AUTH_HOSTS.get(ref.registry, set())
        if parts.scheme != "https" or realm_host not in allowed_hosts:
            raise RegistryError(f"token service {realm_host or realm[:60]!r} is not allowed "
                                f"for {ref.registry}")
        service = params.get("service", "")
        scope = f"repository:{ref.repository}:pull"
        key = (realm, service, scope)
        with self._lock:
            if key in self._tokens:
                return self._tokens[key]
        query = urllib.parse.urlencode({k: v for k, v in (("service", service),
                                                          ("scope", scope)) if v})
        sep = "&" if parts.query else "?"
        try:
            resp = self.http.request("GET", f"{realm}{sep}{query}", retries=1,
                                     redirects=False)
        except HttpError as e:
            raise RegistryError(f"token service: {e}") from None
        if resp.status in (401, 403):
            raise RegistryError("the registry needs credentials (private image?)")
        if resp.status != 200:
            raise RegistryError(f"token service answered HTTP {resp.status}")
        try:
            data = json.loads(resp.body)
        except ValueError:
            raise RegistryError("token service sent no JSON") from None
        token = data.get("token") or data.get("access_token") if isinstance(data, dict) else None
        if not isinstance(token, str) or not token or len(token) > 16384 \
                or any(c.isspace() for c in token):
            raise RegistryError("token service sent no usable token")
        with self._lock:
            self._tokens[key] = token
        return token
