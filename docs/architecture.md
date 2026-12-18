# aptwarden architecture

aptwarden runs on one central host. It reaches Debian and Ubuntu hosts over SSH,
inventories their installed packages, matches them against vulnerability data and
reports the results. A later phase adds patching behind a staged safety net:
simulation, snapshot, update, healthcheck and rollback.

## Design principles

- **Core works on any Debian or Ubuntu host over SSH.** Proxmox is an optional snapshot
  provider, not a requirement.
- **Agentless.** The only thing deployed to target hosts (for patching) is a small
  root-owned helper script. sudo grants access to that script and nothing else.
- **Few dependencies.** The runtime dependencies are PyYAML and jsonschema. Both are
  available as Debian packages (`python3-yaml`, `python3-jsonschema`). The standard
  library covers everything else: `urllib` (HTTP), `sqlite3` (state and cache), `smtplib`
  (mail) and `subprocess` + OpenSSH (transport). OpenSSH is used instead of paramiko, so
  `ssh_config`, `known_hosts`, ProxyJump and ControlMaster all behave as usual.
- **Debian version semantics are implemented in pure Python** (`aptwarden.debversion`). It
  is tested against a case table generated with `dpkg --compare-versions`, so CI does not
  need dpkg.
- **Matching uses source packages.** The Debian Security Tracker keys everything by source
  package and source version. Binary versions can differ from the source version through
  binNMUs (`+b1`) or a binary-only epoch, e.g. `bsdutils 1:2.41-5` is built from
  `util-linux 2.41-5`. aptwarden therefore compares `${source:Version}`, never the binary
  version.

## Components

| Module | Responsibility |
|---|---|
| `transport` | `ssh` (OpenSSH with connection multiplexing) and `local` |
| `inventory` | `dpkg-query` (binary + source package, versions, status), os-release, architecture, facts such as unattended-upgrades and needrestart |
| `sources` | Vulnerability source plugins: `custom` (own definitions from Git), `debian_tracker`, `osv`, later `trivy` (Docker images) |
| `enrich` | Severity normalisation: CVSS (OSV CVE records, NVD fallback) and CISA KEV |
| `matcher` | Merges findings from all sources per (host, source package, vulnerability); precedence custom > debian_tracker > osv; drops `not-affected` |
| `state` | SQLite: runs, per-host results, findings, first-seen tracking |
| `report` | Text and JSON output |
| `statuspage` | Static read-only HTML page from state.db, written after every run |
| `cli` | `report`, `status`, `patch`, `rollback`, `snapshots`, `patches`, `defs`, `notify test`, `hosts check`, `helper show`, ... |
| `notify` | Run summary and de-duplicated immediate alerts; e-mail notifier, webhooks pluggable |
| `definitions` | Custom definitions: schema, validation, signed-tag Git sync |
| `patch` | Planner, apt simulation checks, maintenance windows, the patch pipeline |
| `snapshot` | Snapshot providers: `proxmox` (LXC and QEMU via API token), `none` |
| `health` | Healthchecks: systemd and Docker (on the host), HTTP and TCP (from the central host) |
| `docker` | Docker inventory through the helper, image references, registry digest checks |
| `helper/` | The root helper and sudoers rule for target hosts |

## Data flow

```
systemd timer ─► aptwarden report
  ├─ sources refresh:  Debian tracker JSON (conditional GET), KEV → cache.db
  ├─ per host (parallel):
  │     inventory ─► sources.match ─► matcher ─► enrich (CVSS, KEV) ─► findings
  ├─ state.db: run, host results, findings, first/last seen
  ├─ output: text/JSON report, notifications
  └─ patch runs: per eligible host the patch pipeline (see Patching)
```

## Vulnerability sources

### Debian Security Tracker (primary)

`https://security-tracker.debian.org/tracker/data/json` is about 85 MB raw and 14 MB with
gzip. It sends `Last-Modified`, so aptwarden makes a conditional request and parses the
data only when it changed. Parsing takes under a second at about 450 MB peak RSS. The
data is reduced to per-release rows and stored in `cache.db`.

For each installed source package and the host's release:

| Tracker state | aptwarden status |
|---|---|
| `resolved`, `fixed_version` = `0` | not affected |
| `resolved`, installed >= fixed | not affected |
| `resolved`, installed < fixed, fixed version present in a release repository | `fixable` |
| `resolved`, installed < fixed, fix not yet in any repository (e.g. next point release) | `fix-pending` |
| `open` | `no-fix` |
| `undetermined` | `undetermined` |

A `fixable` finding whose fixed version is only in repositories missing from the host's
apt sources (read with `apt-get indextargets`, compared by suite name) keeps its status
and gets `missing_source`, e.g. `trixie-security`. The host gets a warning, and patch
previews hold the package back.

### OSV.dev (secondary)

OSV's Debian records (`DEBIAN-CVE-*`) are generated from the Debian tracker. For dpkg
packages they mainly add redundancy if the tracker is unavailable. aptwarden queries
`/v1/querybatch` with source package and source version, then hydrates every
vulnerability once. Hydrated records are cached by `(id, modified)`. A batch answer
must have exactly one result per query, otherwise the source fails for the run: a
query without a result would look free of vulnerabilities. A listed record that OSV
does not serve (HTTP 404) is taken from the cache in an older version if there is one;
otherwise the hosts it was listed for get a warning naming it. OSV becomes more
important for Docker images and language ecosystems later.

For Ubuntu hosts OSV is the only source so far. Canonical publishes `UBUNTU-CVE-*`
records in the ecosystems `Ubuntu:<version>:LTS` (April releases of even years) and
`Ubuntu:<version>`, one entry per release and source package. A fixed event means the
fix is released to the release's `-security`/`-updates` pockets, so the finding is
`fixable`; an entry without one is `no-fix`. For LTS releases aptwarden also queries
the Ubuntu Pro ecosystem (`Ubuntu:Pro:24.04:LTS`). It covers other packages than the
release's ecosystem: universe packages in esm-apps, and after the end of standard
support the release's own fixes in esm-infra. Pro findings are added where the
release's data has none, or replace an open finding with a Pro fix; a Pro fix keeps
`fixable` and gets `missing_source` `<codename>-apps-security (Ubuntu Pro)` (the
pocket comes from the entry's purl) unless the host's suites include it. Since OSV is
the only source for Ubuntu, a failed OSV query fails Ubuntu hosts instead of leaving
them with 0 findings. Canonical's bulk files were measured and not used: the OSV
archive is 12.6 GB uncompressed (152 s to parse daily, same data as the API), the VEX
archive 29.9 GB. Security notices (`USN-*`)
bundle the CVEs of every release they cover and are skipped, except where no CVE
record of the package covers any of their CVEs: some fixes have no CVE at all (e.g.
USN-8945-1, xz-utils). Regression notices (summary `<package> regression`) are always
skipped.

### Severity

The Debian tracker only carries an `urgency`, and most entries are "not yet assigned".
aptwarden computes a normalised severity:

1. a custom definition's severity
2. Debian urgency `unimportant` or Ubuntu priority `negligible` → `low` (the
   distribution knows when an issue does not apply to its build)
3. CVSS base score → critical (>= 9.0), high (>= 7.0), medium (>= 4.0), low (> 0)
4. Debian urgency `high`/`medium`/`low`, Ubuntu priority `critical` to `low`
5. `unknown`

CVSS comes from OSV's `CVE-*` records. They carry the CVSS vector, are fast and have no
tight rate limit. aptwarden computes the CVSS 3.x base score from the vector itself. NVD
(API 2.0) is the fallback for CVEs without a v3 vector, for example v4-only. NVD is
rate-limited (5 requests per 30 s without an API key), so lookups run within a time
budget per run. Missing scores are filled in on later runs. Results, including negative
results, are cached.

A CVE listed in CISA KEV (known exploited) is flagged and will raise an immediate alert
in phase 2.

### Noise control

A typical Debian host has hundreds of open CVEs without a fix (no-dsa, postponed,
unimportant). The report separates **fixable now** from everything else. The default
summary shows fixable findings at or above a configurable severity. `--all` shows
everything.

## Patching

```
plan → preflight → simulate → snapshot → apply → restart → healthcheck ─┬─ ok   → patched
                                                                        └─ fail → rollback (auto) / alert (manual)
```

1. **plan:** Select fixable findings allowed by the host policy (severity, KEV, not
   restricted by a definition's `report` action). Group them by installed source
   package; every installed binary of that source is upgraded together. Refresh the
   package lists (helper `update`), read the candidates (`apt-cache policy`) and
   resolve each candidate's **source** version (`apt-cache show`), because binary
   versions differ by epoch or binNMU (`bsdutils 1:2.41.5-0+deb13u1` comes from
   `util-linux 2.41.5-0+deb13u1`, `libcap2 1:2.75-10+deb13u1+b3` from
   `1:2.75-10+deb13u1`). The candidate must reach the fixed version and must not be
   blocked by a definition.

   **Release updates** (`patch_scope: release`) replace the selection: after the
   helper `update`, the unprivileged `apt-get -s --with-new-pkgs
   --no-install-recommends upgrade` lists every pending update (apt keeps holds, pins
   and Ubuntu's phased updates back). `apt-cache policy` without arguments gives the
   Release fields of each package file, `apt-cache policy <pkgs>` which files offer
   each target version. A version counts only if every file offering it belongs to the
   host's own release (Debian: `o=Debian`, `n` = codename, `-updates`, `-security`;
   Ubuntu: `o=Ubuntu`, `a` = the same three suites, plus the Ubuntu Pro ESM pockets).
   Binaries are grouped by source package as above; a group with a foreign version,
   a blocked candidate, a definition's `report` action, a non-upgrade or mixed source
   versions is held back as a whole. Names and versions from the host are validated
   like the inventory's. A snapshot provider is mandatory, and the plan must fit into
   one helper call (500 packages). The rest of the pipeline is the same, except that
   `allow_extra_upgrades` never applies and new packages are only allowed in the
   version apt's upgrade simulation chose.
2. **preflight:** The helper must answer via `sudo -n`. Healthchecks must be
   configured and pass *before* patching, so a pre-existing problem cannot trigger a
   rollback. The Proxmox snapshot feature must be available (a mount point on storage
   without snapshots fails here), and the guest must be the host: one of the MAC
   addresses of its `netN` devices must be on the host (`/sys/class/net/*/address`), or,
   for a guest without network devices, its name must be the host's short hostname.
   Otherwise a wrong `snapshot.vmid` would snapshot one guest, patch another and roll
   back the first one on a failure.
3. **simulate:** `apt-get -s install --only-upgrade pkg=ver ...` with exactly the plan.
   aptwarden aborts on any removal, any newly installed package (allowlist
   `allow_new_packages`), any upgrade outside the plan (`allow_extra_upgrades`), any
   apt error, and any target version mismatch.
4. **snapshot:** `aptw_<run-id>` (letters, digits and `_`; at most 40 characters),
   without RAM state unless `snapshots.vmstate`. The snapshot is recorded in
   `state.db`. Only recorded `aptw_` snapshots are ever rolled back to or deleted.
5. **apply:** helper `install` with the same arguments, plus the extra upgrades and new
   packages the policy allowed, each as `pkg=ver` from the simulation. The helper
   simulates again and refuses the transaction if it differs (see
   [Target host privileges](#target-host-privileges)). A refusal (exit status 2)
   ends the run as `aborted` without a rollback, since nothing changed; the unused
   snapshot is removed by the normal cleanup. The helper's simulation and install are
   two apt runs without a lock in between (apt's simulation takes none), so package
   lists refreshed or another apt run in that moment could still change the
   transaction. aptwarden therefore compares dpkg's list of installed packages, read
   before the snapshot, with the list after the install: every target must have its
   version, and any other change (a package removed, new or upgraded to a version that
   was not given to the helper) fails the install, which rolls back. So does a change
   of `ID` or `VERSION_CODENAME` in `/etc/os-release`.
6. **restart:** needrestart `auto` (helper `needrestart restart`), `list` or `off`.
   needrestart's batch mode (`-b`) only lists services and never restarts them, so the
   helper lists (`-r l -b`), restarts without batch mode (`-r a -l`) and lists again.
   What is still listed is printed as `APTWARDEN-PENDING: <unit>`; only the other
   services count as restarted, the pending ones become a note of the result.
   With `reboot: if-required`, the host reboots when `/run/reboot-required` exists or
   needrestart reports a pending kernel. aptwarden waits until the boot marker changes.
   The marker is the kernel boot id plus the start time of PID 1, so it also works for
   LXC, which shares the host kernel.
7. **healthcheck:** after `health.grace`, retried `health.retries` times. A check never
   raises: whatever goes wrong while checking (e.g. a service that answers garbage or
   dies mid-response) is a failed check.
8. **rollback:** Proxmox rollback with `start=1`. For a running LXC this takes about
   3 s, because Proxmox stops and restarts the container itself. aptwarden then waits
   for the host and runs the healthchecks again. If they still fail, the status stays
   `rolled-back` (the rollback worked, and it is an alert anyway) and the reason says
   "healthchecks still fail after rollback". With `rollback: manual` it only alerts;
   `aptwarden rollback --host H` does it later and exits with 1 if the rollback failed
   or the healthchecks still fail afterwards.
9. **cleanup:** at the end of a patch run, or with `aptwarden snapshots cleanup`,
   recorded snapshots (active or rolled back) older than `snapshots.keep` are deleted.
   A snapshot still needed for a rollback (`needs-manual-rollback`, `failed`,
   `rollback-failed`) is kept.

**Unexpected errors:** an error the pipeline does not know (a bug, an answer nobody
expected) is handled like any other failure of the stage it happened in: before the
snapshot the run is `aborted`, afterwards it is rolled back or ends as `failed` /
`needs-manual-rollback`, and a rollback that crashes is `rollback-failed`. The result is
stored and alerted either way, and the patch run goes on with the next host. If even
that fails (e.g. the result cannot be stored), the host is reported as `failed` with
"the state of the host is unknown".

**Statuses:** `patched`, `rolled-back`, `needs-manual-rollback`, `failed`,
`rollback-failed`, `aborted` (nothing changed), `nothing-to-do`, `skipped`,
`dry-run`. Every status from `rolled-back` through `rollback-failed` raises an
immediate alert and marks the run `partial`. `aborted` marks the run `partial` too (exit
status 1), since the host was not patched, but raises no alert. Patch runs come from an
hourly timer, so they only send mail when something happened or an abort has a new
reason.

**Without a snapshot provider** (plain Debian servers), patching needs
`allow_without_snapshot: true`. A failed healthcheck then ends as `failed` with an
alert, because apt downgrades are not a reliable rollback.

A patch lock (`flock` on `state_dir/patch.lock`) keeps the timer and a manual run from
overlapping. `aptwarden rollback` and `aptwarden snapshots cleanup` (except with
`--dry-run`) take the same lock and fail while a patch run holds it, so they never roll
back or delete a snapshot a running patch depends on.

### Target host privileges

A sudoers rule on `apt-get` itself amounts to root (`-o APT::Update::Pre-Invoke::=/bin/sh`).
Target hosts therefore get `/usr/local/lib/aptwarden/aptwarden-helper`
(`aptwarden helper show`), a POSIX shell script owned by root. The `aptwarden-helper`
Debian package installs it as `/usr/lib/aptwarden/aptwarden-helper` and links the old
path to it, so `ssh.helper` stays the same in mixed fleets. Its properties:

- **Fixed subcommands:** `version`, `update`, `simulate`, `install`, `needrestart
  list|restart`, `pin` and `reboot`.
- **Strict argument checks:** arguments must be `package=version` with a restricted
  character set. Package names start alphanumeric, so options are impossible, and
  `--` separates them for apt.
- **Only the named transaction:** it always runs `--only-upgrade --no-remove
  --no-install-recommends` and keeps existing config files. `--only-upgrade` alone still
  installs new dependencies, and the central simulation can be outdated by the time
  `install` runs (package lists may change in between). So `install` simulates again
  and aborts, before changing anything, if apt would install a package that is not
  among its `package=version` arguments, a different version, or remove anything. What
  remains is the short gap between this simulation and the install, not the whole
  snapshot step.
- **Fixed environment:** `PATH`, `DEBIAN_FRONTEND=noninteractive`, and
  `NEEDRESTART_SUSPEND` (needrestart runs explicitly with the host's mode).

sudo allows exactly this script (`aptwarden helper show --sudoers`). Inventory needs no
privileges.

**Versions:** each feature needs a minimum helper version (`HELPER_FEATURES` in
`patch/runner.py`: patching 3, `pin` 4); newer helpers are accepted. A new helper
version therefore does not stop patching on hosts that have not updated yet, only the
feature that needs it. The central host has no way to replace the helper: updates come
through the host's own apt sources (the package) or whoever runs the installer.

### Proxmox token

The token belongs to a dedicated user and has privilege separation. The role
`VM.Audit, VM.Snapshot, VM.Snapshot.Rollback, VM.PowerMgmt` is granted to both the user
and the token on a pool that contains only the guests aptwarden may touch, so other
guests and the node are inaccessible. This is verified against PVE 9.2. The API
certificate is pinned by its SHA-256 fingerprint or verified against a CA.

## Docker containers

Hosts with `docker.enabled` get a Docker inventory in every scan. The Docker socket
amounts to root, so it goes through the helper (`docker list`, helper 5). The helper
lists the containers (`docker container ls`), then prints selected fields of each
(`docker container inspect` with a Go template that passes every value through
`json`; docker runs it on the inspect JSON as maps, where a missing key such as
`State.Health` is an error, so optional keys go through `index` and `with`) and of the
images they run (`docker image inspect`): name, `Config.Image`,
image id, state, health, restart policy, the compose project and service labels, and
the image's tags and repository digests. Never `Config.Env` or other labels: a
container's environment often holds passwords. A container removed between the
listing and the inspect is left out; the header line carries the listed count, so the
central host notes the gap.

The central host validates every field (names, references, ids, states) and skips
invalid lines with a note. A Docker failure (no Docker, an old helper, garbage) becomes
a host note; the package scan of the host goes on.

**Newer images.** A reference is normalised as Docker does (`nginx` is
`docker.io/library/nginx:latest`). References by digest are `pinned`, images without a
repository digest for the reference's repository (built or loaded locally) are
`local`; neither is checked. For the rest, the central host asks the registry for the
tag's digest: `HEAD /v2/<repository>/manifests/<tag>` with the manifest list and index
types in `Accept`, so the answer is the multi-platform digest that `docker pull` stores
in `RepoDigests`. Docker Hub does not count HEAD requests against its pull limit. A
`401` names a token service (`WWW-Authenticate: Bearer realm=…`); aptwarden gets an
anonymous pull token there. The tag's digest among the image's repository digests means
`current`, otherwise `available`.

The references come from the hosts. So that a host cannot make the central host request
arbitrary URLs, only registries in `docker.registries` are asked, only over HTTPS, and
token services only on a listed registry's host or a known separate one
(`auth.docker.io` for Docker Hub, `gitlab.com` for GitLab's registry); every part of
the URL is validated by the reference parser. Answers are cached in `cache.db` for
`docker.check_interval`; failures are not cached.

**Updating compose projects** (`docker.update`) is part of the patch pipeline:

```
plan (+ docker targets) → preflight → simulate → pull → snapshot → apply → docker up →
verify → restart → healthcheck ─┬─ ok → patched
                                └─ fail → rollback (snapshot, or previous images)
```

A compose file is root on the host, so the helper only acts on projects listed in the
root-only `/etc/aptwarden/docker-targets` (`compose PROJECT DIRECTORY`), and only if the
directory, every directory above it, the compose files and `.env` are owned by root and
not writable by group or others (no symlinks). The caller names a listed project and
validated service names; the helper runs compose in the listed directory with the
project's name: `pull --quiet SERVICE…`, then `up --detach --no-build --pull never
--no-deps SERVICE…`, so only the named services are recreated, only with the images
pulled before. Pulling changes no running container and happens before the snapshot
(an abort there changes nothing).

After `up`, aptwarden lists the containers again: each updated service must run an
image other than before, with a repository digest of its reference. A failure is
handled like a failed install: rollback to the snapshot. Without a snapshot provider
Docker updates are allowed (packages still need `allow_without_snapshot`): the helper's
`docker revert` points each service's reference back at its previous image id (taken
from the result) with `docker tag` and recreates the services. Volumes are not
reverted. A result records `packages_changed` and `docker_changed`; if packages were
installed too, a revert leaves the run `failed`.

The (service, reference, digest) of an update that failed in a run without package
changes is not tried again, so an hourly patch timer does not recreate a service every
hour; the next newer image is tried.

**Single containers** (`container NAME` in the targets file) have no file that
describes them, so the helper recreates them from their own inspect data, with a small
stdlib Python program embedded in the helper (`python3 -I -`, talking to the Engine API
on the local socket). The caller names only a listed container and a token (the run
id). The program:

- refuses what it cannot recreate faithfully: compose or swarm containers, `--rm`,
  legacy links, a container in another one's network namespace, one whose network, PID
  or IPC namespace other containers join (they would lose it), stopped containers.
  `docker check container NAME` runs these checks alone (read only) while the run is
  planned, so a refused container is skipped before pull and snapshot; a refusal at
  `up` that changed nothing on the host ends the run as aborted, without a rollback;
- builds the create request from `Config` and `HostConfig` minus what the old image
  set (environment entries, command and entrypoint, labels, exposed ports, volumes,
  healthcheck, ... equal to the old image's), so the new image's defaults apply; binds
  the anonymous volumes of the old container by name so their data stays; keeps every
  network with aliases, fixed addresses and MAC addresses (API 1.44+);
- removes containers kept by earlier updates, but only while the current one runs
  healthy; stops the container, renames it `NAME.aptw-TOKEN`, sets its restart policy
  to `no` (a stopped container with `always` would come back after a daemon restart),
  creates and starts the new one; on any error it puts the old one back itself (exit
  2: nothing changed);
- `revert` removes the new container and puts the kept one back with the restart
  policy the new one had.

Kept containers (`NAME.aptw-…`) are no update candidates in the inventory, nor in
the status page's image update count.

Registry requests never follow redirects: the bearer token must not reach another
host, and a redirect target is not on the allowlist. A redirect is reported as an
error of that image's update check.

The `docker` healthcheck requires 10 seconds of uptime (from the container's
`StartedAt` and the host's clock in the listing): a container in a restart loop is
"running" for a moment after each start.

## Custom definitions

Definitions live in a separate public repository
([aptwarden-definitions](https://github.com/ramhee98/aptwarden-definitions)): one
YAML file per definition, validated against `schemas/definition-v1.schema.json`
plus semantic checks (versions parse, ranges ordered, unique ids matching file
names, `auto-patch` has a fixed version).

```yaml
schema_version: 1
id: AW-2026-0002
aliases: [CVE-2026-24061]
summary: "inetutils telnetd: remote authentication bypass"
severity: critical
package: inetutils            # source package
affected:
  - release: trixie           # codename, or "any" (every Debian release)
    ranges: [{introduced: "0", fixed: "2:2.6-3+deb13u1"}]
action: auto-patch            # report | auto-patch | block
```

**Releases.** Debian and Ubuntu never share a codename, so a release names the
distribution too. `any` means every Debian release: Ubuntu's versions differ per
release (`1.2-3ubuntu0.24.04.1`), and existing definitions must not apply Debian
version ranges to Ubuntu hosts. A definition for Ubuntu names each release. This
needs no new field, which older aptwarden versions would reject (all or nothing);
they only warn about an unknown release.

**Precedence.** The `custom` source has the highest priority. For every
vulnerability a definition lists, the definition decides status, fixed version
and severity. If the installed version is outside its ranges, the definition
emits `not-affected` and the matcher drops other sources' findings for that
vulnerability (false-positive overrides).

**Trust model (public repository).**

- **Signed release tags, not branches.** Anyone may commit to `main`.
  aptwarden only activates the newest tag `vYYYY.MM.DD[.N]` that
  1. carries a valid SSH signature by a key in the local `allowed_signers` file
     (never taken from the repository). git verifies in the format of the signature,
     not of `gpg.format`, so tags with an OpenPGP or X.509 signature are refused
     before `verify-tag`, and the programs for those formats are set to `false`,
  2. descends from the last accepted commit (no rollback, no rewritten history),
  3. validates completely (all or nothing).

  Newer tags failing a check are rejected once with an alert, older valid tags
  are still considered, and the accepted state stays active otherwise. Tags are
  immutable: a moved tag is refused at fetch.
- **The signature covers the whole tree.** The maintainer signs after reviewing
  the diff since the last release, so pull requests can be merged in the web UI
  without weakening the model.
- **Files are read from the verified commit** (`git archive`), not from a
  working tree. Git runs with system and global config disabled.
- **The accepted definitions are stored in `state.db`,** so wiping the cache or a
  broken upstream cannot remove or roll them back.
- **Definitions only tighten local policy.** `auto-patch` takes effect only if the
  host policy already allows auto-patching for that severity.
- **Definitions are data only:** no package sources, commands or scripts.

**`block`** marks versions as known-bad (think xz 5.6.x):

- installed blocked versions always raise an alert, whatever their severity,
- the patch pipeline never installs them,
- with `policy.enforce_block: pin`, each report run pins the available blocked
  versions of installed packages to priority -1 in
  `/etc/apt/preferences.d/aptwarden-block`, written by the helper, so manual `apt` runs
  and unattended-upgrades skip them too.

## Storage

| Path | Content | Safe to delete |
|---|---|---|
| `/var/lib/aptwarden/state.db` | runs, host results, findings, first/last seen | no (history) |
| `/var/cache/aptwarden/cache.db` | tracker data, OSV records, CVSS, KEV | yes (re-downloaded) |

## Security of the central host

The central host holds SSH access to every target and, later, a Proxmox API token. It
runs as a dedicated `aptwarden` user under systemd hardening (`ProtectSystem=strict`,
`NoNewPrivileges`, `StateDirectory`, `CacheDirectory`). Secrets are read from files or
from systemd credentials (`*_file` keys) and never stored inline. On the target hosts,
`authorized_keys` should restrict the key with `from="<central host IP>"`.

## Risks

- **Rollback discards data written after the snapshot,** such as received mail and
  database writes. The window is minutes. For mail hosts (PMG, mailcow) `rollback: manual`
  is recommended.
- **Simulation only checks package resolution.** Pre- and post-patch healthchecks plus
  needrestart cover the gap. The quality of the healthchecks determines the safety.
- **LXC snapshots** fail when a mount point lives on storage without snapshot support,
  and bind mounts can prevent them depending on the configuration. `hosts check` verifies
  the snapshot feature through the Proxmox API, and that the guest is the host.
- **PVE nodes** require `apt full-upgrade`, and selectively upgrading Proxmox packages is
  risky. Nodes default to report-only. An explicit full-upgrade mode may follow.
- **unattended-upgrades running in parallel** is allowed. aptwarden waits for the dpkg lock
  and flags the host as patched outside the safety net.

## Alternatives considered

- **Vuls:** mature agentless SSH scanning. It needs Go and several database services, has
  no custom definitions in this form, and no snapshot-backed patch flow.
- **debsecan on every host:** decentralised, no policy, no custom definitions.
- **Ansible for execution:** a large dependency for a handful of commands.
- **paramiko:** an extra dependency that ignores `ssh_config` and ProxyJump.
- **pydantic:** an extra dependency. JSON Schema also gives users of the definitions
  repository editor completion.

## Phases

1. Inventory, Debian tracker + OSV matching, CVSS/KEV enrichment, report and status (text
   and JSON), state database, JSON logs, systemd timer.
2. Notifications (email, ntfy, Slack-compatible, generic webhook), alert de-duplication.
3. Definitions repository: schema, signed-tag sync, rollback protection, precedence,
   block alerts.
4. Patching: helper, simulation checks, Proxmox snapshots, healthchecks,
   needrestart/reboot, automatic rollback, cleanup, maintenance windows, live
   integration tests.
5. Static status page (done). Later: Trivy plugin for Docker images.
6. Docker: inventory and newer images per tag, `docker` healthcheck, updating compose
   projects and single containers (done). Next: Trivy.
