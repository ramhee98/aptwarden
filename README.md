# aptwarden

CVE monitoring and controlled patching for Debian and Ubuntu hosts.

aptwarden runs on one central host and connects to your Debian and Ubuntu servers over
SSH. It inventories their installed packages and matches them against the Debian
Security Tracker, OSV.dev (for Ubuntu: Canonical's records, including Ubuntu Pro) and
your own signed definitions, scores the findings with CVSS and
CISA KEV, and reports what can be fixed right now. No agent runs on the target hosts,
and reporting needs no root privileges there.

Where you allow it, aptwarden also patches, behind a staged safety net:

1. simulation
2. Proxmox snapshot
3. upgrade of exactly the affected packages
4. service restarts
5. healthchecks
6. automatic rollback on failure

> **Status:** Done:
>
> - reporting
> - e-mail notifications
> - signed custom definitions
> - patching with Proxmox snapshots and rollback
> - a static status page
> - Ubuntu hosts, including Ubuntu Pro fixes (see [Ubuntu hosts](#ubuntu-hosts))
>
> - Docker containers: which run an outdated image for their tag, and updating them
>   (compose projects and single containers, see [Docker containers](#docker-containers))
>
> Scanning container images for vulnerabilities is planned. See
> [docs/architecture.md](docs/architecture.md).

## How it works

```
aptwarden report
  ├─ refresh feeds   Debian tracker JSON (conditional GET), CISA KEV → cache.db
  ├─ per host        ssh → dpkg-query, os-release → match (OSV queried live) → CVSS/KEV
  │                  → state.db
  └─ output          text or JSON report
```

- **Matching uses source packages and source versions.** That is how Debian tracks
  security fixes. `bsdutils 1:2.41-5`, for example, is built from `util-linux 2.41-5`.
- **Version comparison** is a pure Python port of dpkg's algorithm. It is tested against
  4000+ cases generated with `dpkg --compare-versions`.
- **Each finding gets one status:**
  - `fixable`: the fix is in the release's repositories. If it is only in a repository
    the host's apt sources lack (usually `<codename>-security`), it stays `fixable` but
    is marked `needs trixie-security`, and the host gets a warning. See
    [Missing security sources](#missing-security-sources).
  - `fix-pending`: fixed in Debian but not published yet, e.g. it waits for the next
    point release
  - `no-fix`: open in this release
  - `undetermined`: Debian has not decided yet
- **Severity:** Debian `unimportant` wins first, then the CVSS base score, then Debian's
  urgency. CVSS vectors come from OSV, and NVD is the rate-limited fallback.
- **CISA KEV:** CVEs in the KEV catalog are flagged and always shown.

### Missing security sources

Debian publishes most security fixes in `<codename>-security` first, and adds them to
the release itself only with the next point release. A host whose apt sources lack
`trixie-security` cannot install those fixes. Each scan reads the host's package sources
with `apt-get indextargets`, which needs no root and resolves one-line and deb822 files,
disabled entries and aliases like `stable-security`. aptwarden then compares the suites
with the repositories the Debian tracker lists for the fix:

- **The finding stays `fixable`** and still counts in the totals, alerts and mails. A
  host that cannot install its fixes should not look healthier than one that can.
- **It is marked** `needs trixie-security` in the report (`FIXED` column), on the status
  page and in `findings[].missing_source` of the JSON output.
- **The host gets a warning**, e.g. `apt sources lack trixie-security: 12 fixable
  vulnerabilities in 4 packages cannot be installed until it is added`. It appears in
  the report, the summary mail and the status page, which also lists it under **Needs
  attention**.
- **`hosts check` notes** `apt sources lack trixie-security` for every host without it
  (not for sid), even before a vulnerability is affected. It notes `apt sources unknown`
  when apt cannot list its sources (apt older than 1.1).
- **Patch previews hold these packages back.** The patch run itself skips them anyway,
  because apt offers no candidate.

Only the suite names are compared, so a local mirror counts as long as it keeps them.
Before the first `apt update` on a host, apt knows only the names written in its
sources; an alias like `stable-security` there is not resolved to the codename.

**The sources must be readable without root.** aptwarden reads apt's view as the SSH
user. If a sources file is not readable for it (e.g. `/etc/apt/sources.list` with mode
0600), apt only warns and sees none of that file's repositories, so the host would look
as if it had no updates. aptwarden notices apt's warning: the report and the status
page show `apt cannot read /etc/apt/sources.list without root …`, `hosts check` notes
`apt sources NOT readable without root`, and a patch run (both scopes) is `aborted`
before anything changes. Make the file readable with `chmod 644`; repository
credentials belong in `/etc/apt/auth.conf.d`, not in the sources.

### Ubuntu hosts

Ubuntu hosts are scanned and patched like Debian hosts. The differences:

- **Data comes from OSV only:** Canonical's `UBUNTU-CVE-*` records, queried live for the
  host's release (`Ubuntu:24.04:LTS`). Keep the `osv` source enabled. If OSV cannot be
  reached, Ubuntu hosts fail for that run (`no vulnerability data for Ubuntu 24.04 LTS
  (noble): osv: …`) instead of showing no findings.
- **Statuses:** a released fix is `fixable`, everything else `no-fix`. There is no
  `fix-pending` (no point releases) and no `undetermined`.
- **Ubuntu Pro:** for LTS releases aptwarden also queries Ubuntu Pro's data. It covers
  universe packages (esm-apps) and, after the end of standard support, the release
  itself (esm-infra). A fix that only Ubuntu Pro has stays `fixable` and is marked
  `needs noble-apps-security (Ubuntu Pro)`, like a missing `trixie-security` on Debian
  (see above), unless the host has Ubuntu Pro attached.
- **Security notices without a CVE** are reported by their id (`USN-8945-1`) where no
  CVE record covers them.
- **Severity:** Ubuntu's priority `negligible` counts like Debian's `unimportant`; the
  other priorities apply after CVSS, like Debian's urgency.
- **End of support:** from the host's `/usr/share/distro-info/ubuntu.csv`. After the end
  of standard support the host gets a warning that fixes come only through Ubuntu Pro.
- **Only Ubuntu itself:** derivatives such as Linux Mint fail the inventory, because
  their own repositories are not covered. Debian derivatives (`ID_LIKE=debian`) are
  scanned as Debian.
- **Custom definitions** apply to Ubuntu only for named releases (`release: noble`), see
  [Custom definitions](#custom-definitions).
- **Ubuntu 26.04 uses sudo-rs** as `sudo`. The helper's sudo rule works with it.

### Docker containers

With `docker.enabled` on a host, every report also lists the host's Docker containers
and checks whether the registry has a newer image for each container's tag:

```yaml
docker:                          # defaults for every host
  check_interval: 6h             # a registry's answer is reused this long
  registries: [docker.io, ghcr.io, quay.io, lscr.io, gcr.io, mcr.microsoft.com,
               public.ecr.aws, registry.gitlab.com]
hosts:
  - name: apps01
    docker: {enabled: true}      # check_updates: false only lists the containers
```

- **Helper 5 is needed on these hosts,** since the Docker socket amounts to root. The
  helper's `docker list` only reads, and prints selected fields only (name, image,
  state, health, restart policy, compose project and service, the image's digests),
  never a container's environment. Hosts without `docker.enabled` keep working with
  older helpers.
- **The check runs from the central host:** a `HEAD` request for the tag's manifest,
  which Docker Hub does not count against its pull limit, with an anonymous token for
  public images. The digest is compared with the digests of the image the container
  runs. Only registries in `docker.registries` are asked, over HTTPS; images from
  others are listed as not checked. Private images need credentials, which aptwarden
  does not support yet.
- **Results:** a host note `docker: newer image for 2 containers (web/nginx
  (web-nginx-1): nginx:1.27, …)`, an `image updates` badge on the status page and
  `image_updates` in `status.json`. Images referenced by digest count as pinned, images
  built or loaded on the host (no registry digest) as local; neither is checked.
- **Updating** is opt-in per host and per compose project, see below.

#### Updating containers

With `docker.update: true` and `patch` in `policy.modes`, patch runs recreate the
containers that have a newer image for their tag: services of compose projects and
single containers (`docker run`):

```yaml
hosts:
  - name: apps01
    docker: {enabled: true, update: true}
    snapshot: {provider: proxmox, vmid: 120, type: lxc}
    policy: {modes: [report, dry-run, patch], window: ["Sun 03:00-05:00"]}
    healthchecks:
      - docker: web/*
      - docker: vaultwarden
      - http: https://web.example.org/healthz
```

On the host, list what aptwarden may update in `/etc/aptwarden/docker-targets`
(root-owned, not writable by others):

```
# compose PROJECT DIRECTORY
compose web /srv/web
# container NAME
container vaultwarden
```

- **Root-only projects:** the directory, every directory above it, the compose files
  (`compose.yaml`, `docker-compose.yml`, their `override` files) and `.env` must be
  owned by root and not writable by group or others. A compose file is root on the
  host (`privileged: true`, a bind mount of `/`): whoever may change it could use
  aptwarden's helper to run anything. Files the compose file includes (`include:`,
  `extends:`, `env_file:`) should be root-only too. `aptwarden patch --dry-run` notes
  projects the host refuses and why.
- **The flow:** pull the newer images (the running containers stay as they are), the
  snapshot, recreate exactly the containers with a newer image, check that each runs a
  new image of its repository, then the healthchecks. A registry may publish a new
  digest for an unchanged image (a multi-platform image's index changes when another
  platform is added): the pull then only adds the digest to the image the container
  already runs, and the run notes `already runs the newest …` instead of taking a
  snapshot. Package updates of the same run
  come first, so one snapshot covers both. Compose services are recreated with
  `docker compose up --detach --no-build --pull never --no-deps SERVICE...`.
- **Single containers** are recreated from their own configuration: what was given
  to `docker run` (environment, ports, volumes, networks with aliases and fixed
  addresses, restart policy, labels, healthcheck, ...) is kept; what the old image set
  (its environment, command, labels, ...) comes from the new image. Anonymous volumes
  keep their data. The old container is stopped, renamed `NAME.aptw-RUN` with restart
  policy `no` and kept until the next update. aptwarden refuses containers started with
  `--rm` or legacy `--link`, containers in another container's network namespace or
  whose namespaces others join, stopped containers, and containers of compose or swarm;
  it checks this while planning, before pull and snapshot, and the run notes why a
  container is skipped. Needs `python3` on the host.
- **Rollback:** to the snapshot, like packages. Without a snapshot provider, Docker
  updates do not need `allow_without_snapshot`: aptwarden points each compose
  service's tag back at its previous image and recreates it, and puts a single
  container's kept original back. Data the new image changed in volumes (e.g. a
  database migration) stays changed, so a snapshot is still the safer net.
- **No retry loop:** an image whose update was rolled back is not tried again for that
  container, however many runs later; the next newer image is.
- **Needs** helper 5, and `docker compose` (Debian: `docker-compose`) for compose
  projects.

## Requirements

- **Central host:** Debian 12 or 13 (a small LXC is enough, 1 GB RAM recommended) with
  Python 3.11+ and the OpenSSH client. It needs outbound HTTPS to
  `security-tracker.debian.org`, `api.osv.dev`, `services.nvd.nist.gov`, `www.cisa.gov`
  and `github.com` (custom definitions, installation, updates). It also needs SSH to
  every target and, for patching, the Proxmox API (port 8006).
- **Target hosts:** Debian (or a Debian derivative with `VERSION_CODENAME`) reachable over
  SSH. Ubuntu hosts are reported through OSV, including Ubuntu Pro fixes (keep the
  `osv` source enabled), and patched like Debian hosts (tested on 24.04 and 26.04, which
  uses sudo-rs). Ubuntu derivatives fail.
  HTTP and TCP healthchecks run from the central host unless `on_host` is set, see
  [Healthchecks](#healthchecks-from-the-central-host-or-on-the-host).

The runtime dependencies are PyYAML and jsonschema. Both come from Debian packages,
PyPI is not needed.

## Setup

### Central host

```sh
apt install python3 python3-venv python3-yaml python3-jsonschema python3-setuptools \
    python3-wheel openssh-client git

useradd --system --home-dir /var/lib/aptwarden --shell /usr/sbin/nologin aptwarden

python3 -m venv --system-site-packages /opt/aptwarden
# a release tag, not the latest commit of main (see "Installing a verified release")
# --no-build-isolation: build with Debian's setuptools, so PyPI is never contacted
/opt/aptwarden/bin/pip install --no-deps --no-build-isolation \
    git+https://github.com/ramhee98/aptwarden@v0.13.0
# or from a wheel built with `pip wheel --no-deps -w dist .`
ln -s /opt/aptwarden/bin/aptwarden /usr/local/bin/aptwarden

install -d -m 755 /etc/aptwarden
install -d -m 700 -o aptwarden -g aptwarden /etc/aptwarden/ssh /var/lib/aptwarden \
    /var/cache/aptwarden
runuser -u aptwarden -- ssh-keygen -t ed25519 -N '' -C "aptwarden@$(hostname)" \
    -f /etc/aptwarden/ssh/id_ed25519

cp contrib/config.example.yaml /etc/aptwarden/config.yaml   # then edit hosts
```

### Target hosts

Reporting only reads the dpkg database, so the SSH user needs no sudo rights. Hosts
that should also be patched additionally get a small helper and a sudo rule, see
[Target hosts: helper and sudo](#target-hosts-helper-and-sudo). Restrict the key to the
central host's address:

```sh
useradd --system --create-home --shell /bin/sh aptwarden
install -d -m 700 -o aptwarden -g aptwarden ~aptwarden/.ssh
echo 'restrict,from="192.0.2.5" ssh-ed25519 AAAA... aptwarden@central' \
    > ~aptwarden/.ssh/authorized_keys
# "aptwarden:" alone sets no group with Ubuntu 26.04's chown (uutils)
chown aptwarden:aptwarden ~aptwarden/.ssh/authorized_keys
chmod 600 ~aptwarden/.ssh/authorized_keys
```

### Host keys

Regular runs use `strict_host_key_checking: yes`: an unknown or changed host key stops
the connection. To record the key of a new host once, use `--accept-new`. It applies
only to hosts not yet in `known_hosts`, and a changed key is still refused:

```sh
runuser -u aptwarden -- aptwarden hosts check --accept-new --host mail01
# mail01: new host key recorded: SHA256:Fmls... (ED25519)
```

Compare the printed fingerprint with the host's own fingerprint
(`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the host). Alternatively,
pre-populate `/var/lib/aptwarden/known_hosts` with `ssh-keyscan` after checking the
fingerprints.

### Timer

```sh
cp contrib/systemd/aptwarden-report.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now aptwarden-report.timer
journalctl -u aptwarden-report.service      # report plus JSON log lines
```

- **Exit code:** the service exits with 1 when a host or feed failed, so failures show
  up in `systemctl --failed`.
- **Sandboxing:** the unit's hardening options were tested in an unprivileged Proxmox LXC
  without nesting.

### Running commands

Run aptwarden as the service user: `runuser -u aptwarden -- aptwarden report`. As
root, aptwarden refuses commands that write to state or cache directories owned by
another user. Otherwise it would create root-owned files (e.g. the status page) that
the service and the publish unit can no longer read. Read-only commands such as
`config check` and `helper show` also work as root.

### Updating

```sh
/opt/aptwarden/bin/pip install --no-deps --no-build-isolation \
    git+https://github.com/ramhee98/aptwarden@v0.13.0
aptwarden version && aptwarden config check
runuser -u aptwarden -- aptwarden hosts check
```

Notes on updating:

- **Install release tags,** not `main`: a tag names one reviewed state, `main` is
  whatever was pushed last. Testing an unreleased commit needs `--force-reinstall` while
  the version number stays the same; without it pip keeps the installed copy.
- **Installing a verified release:** pip does not check signatures. When releases are
  tagged with `git tag -s` (see [Development](#development)), check the tag before
  installing from the checked-out tree:

  ```sh
  git clone --quiet https://github.com/ramhee98/aptwarden /root/aptwarden-src
  git -C /root/aptwarden-src -c gpg.format=ssh \
      -c gpg.ssh.allowedSignersFile=/etc/aptwarden/release_signers \
      -c gpg.openpgp.program=false -c gpg.x509.program=false verify-tag v0.13.0
  git -C /root/aptwarden-src checkout --quiet v0.13.0
  /opt/aptwarden/bin/pip install --no-deps --no-build-isolation /root/aptwarden-src
  ```

  `release_signers` lists the release key in `allowed_signers` format, like the
  definitions signers file. git verifies a tag in the format of its signature, whatever
  `gpg.format` says, so the two `program=false` options make sure an OpenPGP or X.509
  signed tag fails instead of being checked against root's own keyring.
- **`aptwarden version`** shows the installed version; the status page and
  `status.json` show it too.
- **State and cache upgrade themselves:** `state.db` and `cache.db` migrate on first
  use. The cache may be rebuilt, which costs one feed download.
- **The systemd units are not part of the package.** If `contrib/systemd/` changed,
  copy the units again and run `systemctl daemon-reload`:

  ```sh
  base=https://raw.githubusercontent.com/ramhee98/aptwarden/main/contrib/systemd
  for u in aptwarden-report.service aptwarden-report.timer aptwarden-patch.service \
           aptwarden-patch.timer aptwarden-status-publish.path aptwarden-status-publish.service; do
      [ -e /etc/systemd/system/$u ] && curl -fsSo /etc/systemd/system/$u $base/$u
  done
  systemctl daemon-reload
  ```

- **The helper on patch targets is not updated by aptwarden.** Each feature needs a
  minimum helper version, so a new aptwarden release does not stop patching on hosts
  with an older helper; only a feature that needs a newer helper is refused there.
  `hosts check` shows the version and what it lacks, e.g. `helper 3 ok (pin needs 4)`,
  and `helper NOT ready: outdated helper` when the host uses such a feature. Update it
  with the `aptwarden-helper` package (apt, configuration management) or
  `aptwarden helper show --install`, see
  [Target hosts: helper and sudo](#target-hosts-helper-and-sudo).

## Configuration

[contrib/config.example.yaml](contrib/config.example.yaml) lists every option with its
default. A minimal configuration:

```yaml
ssh:
  identity_file: /etc/aptwarden/ssh/id_ed25519
  known_hosts_file: /var/lib/aptwarden/known_hosts
hosts:
  - name: proxy01
    address: 192.0.2.10
  - name: mail01
    address: mail01.example.org
    ssh: {port: 2222}
```

- **Validation:** the configuration is checked against a JSON schema. Unknown keys and
  typos are errors.
- **Config path:** `-c` or `$APTWARDEN_CONFIG` overrides the default
  `/etc/aptwarden/config.yaml`.
- **Secrets** are always referenced as files (`*_file`), never inline. A relative path is
  first looked up in systemd's `$CREDENTIALS_DIRECTORY` (`LoadCredential=`).

### Custom definitions

Your own vulnerability definitions come from a Git repository, by default
[aptwarden-definitions](https://github.com/ramhee98/aptwarden-definitions). There
you'll find the format, the actions (`report`, `auto-patch`, `block`) and the release
process. aptwarden activates only signed release tags that descend from the last
accepted one:

```sh
# trust the maintainer key(s); format: <principal> <key>
echo "32970397+ramhee98@users.noreply.github.com ssh-ed25519 AAAA..." \
    > /etc/aptwarden/allowed_signers
```

```yaml
sources:
  custom:
    enabled: true
    url: https://github.com/ramhee98/aptwarden-definitions.git
    allowed_signers_file: /etc/aptwarden/allowed_signers
```

```sh
aptwarden defs sync          # fetch, verify and activate now (otherwise once per refresh_interval)
aptwarden defs list          # the active definitions
aptwarden defs validate DIR  # check a definitions directory, no config needed (CI)
```

- **Precedence:** a definition wins over the Debian tracker and OSV for the CVEs it
  lists, including "not affected".
- **Releases:** `release: any` covers every Debian release, not Ubuntu: Ubuntu's
  versions differ per release, so a definition for Ubuntu names each release (`noble`,
  `resolute`, ...). Older aptwarden versions accept such definitions too; they only
  warn about an unknown release.
- **`block`:** an installed blocked version always raises an alert, and patch runs never
  install a blocked version. With `policy.enforce_block: pin` blocked versions are also
  pinned away on the host, see below.
- **Rejected releases:** a rejected tag (unsigned, foreign key, rollback, invalid
  content) raises one alert, and the previous release stays active.

#### Pinning blocked versions away (`enforce_block: pin`)

By default (`enforce_block: alert`) a `block` definition only stops aptwarden itself.
A manual `apt upgrade` or unattended-upgrades could still install the known-bad
version. With `pin`, each report run also keeps it off the host:

```yaml
policy:
  enforce_block: pin    # alert (default) | pin
```

- **What is pinned:** for every installed source package with an active `block`
  definition, the scan asks the host's apt (`apt-cache show`, no root) for all available
  versions of its installed binaries. Each version built from a blocked source version
  gets `Pin-Priority: -1` in `/etc/apt/preferences.d/aptwarden-block`, so apt never
  installs it. Only exact versions are pinned, no patterns.
- **The installed version is never pinned.** If it is blocked, the alert says so;
  upgrade to a good version.
- **The helper writes the file** (`aptwarden-helper pin pkg=version ...`, see
  [Target hosts: helper and sudo](#target-hosts-helper-and-sudo)). It accepts only
  validated `package=version` pairs and writes nothing but priority -1, so it can keep a
  version out but never force one in.
- **sudo only on changes:** the scan reads the file itself and calls the helper only
  when the pins change. Hosts without installed blocked packages never need it.
- **Pins follow the definitions:** when a definition expires or is withdrawn, or the
  host goes back to `alert`, the next report removes the pins again.
- **Visible in the report:** the host shows `blocked versions pinned away: xz-utils
  5.6.1-1 (AW-2024-0001)` while pins are active, and `enforce_block: pin failed, …`
  as a warning if they could not be written (e.g. a helper older than version 4).
- **Dry runs and `hosts check` write no pins.** For a pin host that does not patch,
  `hosts check` still checks the helper.

A version published after the last scan is not pinned until the next report run. Run
the report timer often enough for the hosts you pin.

### NVD API key

CVSS vectors come from OSV. For CVEs that OSV only has with a CVSS v4 vector, or not at
all, aptwarden falls back to NVD, which allows 5 requests per 30 seconds without a key.
Lookups that don't fit into the per-run budget continue on the next run. A free API key
(<https://nvd.nist.gov/developers/request-an-api-key>) raises the rate tenfold:

```sh
( umask 077; nano /etc/aptwarden/credentials/nvd-api-key )      # paste the key
chown aptwarden: /etc/aptwarden/credentials/nvd-api-key
```

```yaml
enrich:
  cvss:
    nvd:
      api_key_file: credentials/nvd-api-key    # relative to /etc/aptwarden
```

This works for timer runs and for manual `runuser` runs alike. With systemd's
`LoadCredential=` instead, the file may stay root-owned, but then it is only readable
inside the service, not for manual runs. The log line `cvss lookup` shows progress:
`nvd_waiting` drops by about 80 per run with a key, about 9 without.

### Notifications

Each run sends a summary. The summary lists new and resolved vulnerabilities since the
last scan, followed by the full report. An immediate alert goes out for:

- new findings at or above `notify.alert.min_severity` (default `critical`)
- findings listed in CISA KEV, whatever their severity
- hosts that start failing
- runs without any vulnerability data

Each host and vulnerability is alerted once, with a reminder after `remind_after`. A
failed delivery is retried on the next run and marks the run as `partial`.

A report sends one mail: when it has something to alert, the alert is on top and the
summary below it, with `ALERT:` in the subject.

Patch results go into the next summary by default, so hosts patched in different
windows overnight cause one mail in the morning, not one per window (see
`notify.patch_summary` under [Patching](#patching)). In that mode the scan before each
patch run sends no vulnerability alerts, new ones or reminders: the next report sends
them.

```yaml
notify:
  email:
    enabled: true
    host: 192.0.2.25
    port: 25
    security: starttls
    tls_server_name: mx.example.org   # the relay's certificate name when `host` is an IP
    from: aptwarden@example.org
    to: [admin@example.org]
```

```sh
aptwarden notify test                # send a test message
aptwarden report --no-notify         # interactive run without mails
```

If the relay greylists (Proxmox Mail Gateway does by default), whitelist the central
host's address. Otherwise every alert is delayed and the first attempt fails.

## Patching

Patching is opt-in per host. Every configured host is always included in reports;
`policy.modes` only decides whether `dry-run` and `patch` are allowed (`patch` implies
`dry-run`). aptwarden only patches a host when all of these hold:

- its `policy.modes` contains `patch`,
- the run is inside one of its maintenance windows,
- it has healthchecks,
- it has a snapshot provider (or an explicit `allow_without_snapshot: true`; not for
  [release updates](#release-updates-patch_scope-release)).

### Flow

| Step | What happens | On failure |
|---|---|---|
| plan | Select fixable findings allowed by the policy (`auto_patch_severities`, `auto_patch_kev`, not restricted by a definition), refresh the package lists and resolve the apt candidates. Every installed binary of an affected source package is upgraded together. A candidate must reach the fixed *source* version and must not be blocked by a definition. | `nothing-to-do` |
| preflight | Helper reachable via sudo, snapshot feature available, the Proxmox guest is this host (one of its MAC addresses is on the host), healthchecks configured **and passing** | `aborted` |
| simulate | `apt-get -s` with exactly the planned `package=version`s. Any removal, new package or upgrade outside the plan stops the run (`allow_new_packages`, `allow_extra_upgrades`). | `aborted` |
| snapshot | Proxmox snapshot `aptw_<run-id>`, without RAM state by default | `aborted` |
| apply | Install exactly the simulated versions (non-interactive, keep old config files) and verify them with dpkg. The helper simulates again right before and refuses to install anything it was not given as `package=version`, or to remove anything. Extras allowed by the policy are passed explicitly. Afterwards the installed packages are compared with those before: any other change fails the install. | rollback |
| restart | needrestart `auto` (restart the services, then check which ones still need it) / `list` / `off`; reboot `never` / `if-required` | rollback |
| healthcheck | systemd units on the host; HTTP and TCP from the central host or, with `on_host`, on the host itself; with grace period and retries | rollback, or alert only with `rollback: manual` |

The result is one of these statuses:

| Status | Meaning | Alert |
|---|---|---|
| `patched` | upgraded and healthy | no (patch summary mail) |
| `rolled-back` | failed, rolled back to the snapshot | **yes** |
| `needs-manual-rollback` | failed, `rollback: manual`; run `aptwarden rollback --host …` | **yes** |
| `failed` | failed without a snapshot to roll back to, or the run crashed and the state of the host is unknown | **yes** |
| `rollback-failed` | the rollback itself failed | **yes** |
| `aborted` | stopped before any change; the run exits with 1 | mail only if the reason is new |
| `nothing-to-do`, `skipped`, `dry-run` | nothing changed | no |

After the last host, the hosts whose packages the run may have changed (every status
above with an alert, and `patched`) are scanned once more. Their findings on the status
page, the alerts of the run and the next report's "new" and "resolved" come from that
scan, not from the one before patching. If it fails, the scan before patching is kept
until the next report and the run notes why.

A rollback discards everything written after the snapshot, e.g. received mail or
database writes. The window is minutes, but for mail and database hosts consider
`rollback: manual`.

### Release updates (`patch_scope: release`)

By default aptwarden only installs updates that fix a vulnerability
(`patch_scope: security`). With `patch_scope: release` a host gets **every pending
update of its own release** through the same safety net: Debian point releases
(13.7 → 13.8), `trixie-updates` (time zones, certificates) and Ubuntu's `-updates`
pocket. It never upgrades to another release.

```yaml
hosts:
  - name: web01
    snapshot: {provider: proxmox, vmid: 139, type: lxc}
    policy:
      modes: [report, dry-run, patch]
      patch_scope: release
```

- **apt must see the release.** The run is `aborted` if apt, without root, sees no
  repository of the host's release at all (sources missing or not readable, lists
  never downloaded), instead of reporting nothing to do.
- **A snapshot is required.** The configuration is refused for a `patch` host without
  a snapshot provider; `allow_without_snapshot` does not apply. Healthchecks are
  required as always. This also keeps PVE nodes out, which cannot snapshot themselves.
- **What apt offers decides the plan.** After refreshing the package lists, aptwarden
  runs `apt-get -s --with-new-pkgs --no-install-recommends upgrade` as the normal SSH
  user. apt keeps held and pinned packages (including
  [`enforce_block: pin`](#pinning-blocked-versions-away-enforce_block-pin)) and
  Ubuntu's phased updates back and never removes anything; such packages appear as a
  note. New packages that an upgrade needs, such as a new kernel ABI package, are
  installed; nothing else is.
- **Only versions from the host's own release are installed.** For every version,
  aptwarden reads which repositories offer it (`apt-cache policy`) and the Release data
  of those repositories. Every one of them must be the release itself, `-updates` or
  `-security`: on Debian `o=Debian` with the codename (`n=trixie`, `trixie-updates`,
  `trixie-security`), on Ubuntu `o=Ubuntu` with the suite (`a=noble`, `noble-updates`,
  `noble-security`) and Ubuntu Pro's `esm-infra`/`esm-apps` pockets. A version from
  backports, `proposed-updates`, `-proposed`, another vendor's repository, or offered
  there as well, holds its whole source package back with the reason.
- **Definitions still apply.** A source package is held back when its candidate is
  blocked by a definition, or when a definition restricts one of its vulnerabilities
  to reporting.
- **Fail closed.** If the simulation of the plan would still upgrade, install or
  remove anything else, the run is `aborted` before the snapshot. More than 500
  packages (what the helper takes in one call) also abort: upgrade such a host by hand
  once.
- **The release is checked afterwards.** If `ID` or `VERSION_CODENAME` in
  `/etc/os-release` changed during the install, the install counts as failed and is
  rolled back. This check runs in both scopes.
- **Only Debian and Ubuntu themselves.** Derivatives (`ID_LIKE=debian`) are refused,
  their repositories are not known.
- **The helper is unchanged.** Release updates are an ordinary `install` of named
  `package=version`s, so a host needs no new helper.

Results, mails and the status page show these runs as release updates; a package
without a known vulnerability is listed as `(release update)`. The status page cannot
preview such a run, since what apt offers is only known on the host. The severity
flags of `aptwarden patch` (`--all-severities`, `--min-severity`) do not apply.

### Target hosts: helper and sudo

A sudoers rule on `apt-get` itself would be root for anyone who can pass options. Target
hosts therefore get a small root-owned helper. Patching needs it, and so does
[`enforce_block: pin`](#pinning-blocked-versions-away-enforce_block-pin). It has fixed
subcommands and validates every `package=version`. Before it installs, it simulates the
transaction itself and refuses it if apt would install anything not named with exactly
that version, or remove anything. sudo allows this one script and nothing else.

There are two ways to install it:

- **The `aptwarden-helper` Debian package**, for fleets: installed and updated through
  your own apt repository or configuration management, like any other package. See
  [Helper package](#helper-package).
- **The installer script** (`aptwarden helper show --install`), for a few hosts: piped
  to each host over SSH, by hand. See [Installer script](#installer-script).

The central host cannot install or update the helper itself, in either case. See
[SECURITY.md](SECURITY.md#distributing-the-helper).

**Helper versions:** aptwarden does not require the newest helper. Each feature needs a
minimum version, and newer helpers are accepted:

| Feature | Helper commands | Needs |
|---|---|---|
| patching (`modes: [patch]` or `dry-run`) | `update`, `simulate`, `install`, `needrestart`, `reboot` | 3 or newer |
| [`enforce_block: pin`](#pinning-blocked-versions-away-enforce_block-pin) | `pin` | 4 or newer |

A host with an older helper keeps working for everything its version supports. Only a
feature it is too old for is refused, with a message that names the feature and the
version it needs (`outdated helper (aptwarden-helper 3; enforce_block: pin needs version
4 or newer)`). `hosts check` shows what the installed helper can do, e.g. `helper 3 ok
(pin needs 4)`, so you can roll out a new helper when it suits you.

The user `aptwarden` with the central host's key must exist (see
[Target hosts](#target-hosts)); the package creates the user if it is missing, but not
the key. Check from the central host afterwards:

```sh
runuser -u aptwarden -- aptwarden hosts check --host TARGET      # expect "helper 4 ok"
```

#### Helper package

`aptwarden-helper_<version>_all.deb` (`Architecture: all`, version = helper version)
contains the helper as `/usr/lib/aptwarden/aptwarden-helper`. Its postinst:

- creates the user `aptwarden` (`useradd --system --create-home --shell /bin/sh`) if it
  is missing. The `authorized_keys` entry is yours to add, as in
  [Target hosts](#target-hosts),
- links `/usr/local/lib/aptwarden/aptwarden-helper` (the default `ssh.helper`, where
  the installer script puts it) to the packaged helper, replacing a helper the
  installer script left there, so the configuration stays the same in a mixed fleet.
  Anything else at that path is left alone and not allowed in sudoers,
- writes `/etc/sudoers.d/aptwarden` (0440) for both paths, checked with `visudo -c`
  first, and removes misnamed rule files.

`apt remove` deletes the sudoers rule and the link; the user stays. `apt purge` also
deletes the pins of `enforce_block: pin`. sudo comes in as a dependency, needrestart as a
recommendation. With only the package in the fleet you can also set
`ssh.helper: /usr/lib/aptwarden/aptwarden-helper`.

**Getting the package:** every release on GitHub
([Releases](https://github.com/ramhee98/aptwarden/releases)) has
`aptwarden-helper_<version>_all.deb`, the SBOM, `SHA256SUMS` and `SHA256SUMS.sig`. CI
creates the release from the tag after all checks passed; the signature over the
checksums is added by the maintainer with the release key, the same key that signs the
tags. Check it with the `release_signers` file from [Updating](#updating):

```sh
ssh-keygen -Y verify -f /etc/aptwarden/release_signers \
    -I 32970397+ramhee98@users.noreply.github.com -n aptwarden-release \
    -s SHA256SUMS.sig < SHA256SUMS                 # Good "aptwarden-release" signature ...
sha256sum --ignore-missing -c SHA256SUMS         # aptwarden-helper_5_all.deb: OK
```

Or do without the signature: the build is reproducible, so building the package from
the verified tag gives the same checksum:

```sh
# in a clone whose release tag you verified as in Updating ("Installing a verified release")
git -C /root/aptwarden-src checkout --quiet vX.Y.Z
/root/aptwarden-src/tools/build-helper-deb /tmp/helper-deb   # needs dpkg-deb and git
sha256sum /tmp/helper-deb/aptwarden-helper_5_all.deb         # same as in SHA256SUMS
```

**A single host,** or to try it:

```sh
apt install ./aptwarden-helper_5_all.deb
```

**Your own signed apt repository.** aptwarden deliberately runs no public apt
repository: whoever signs a repository the targets trust is root on them, and that
should be you, not the project. You add each new version after verifying it, sign it
with your own key, and roll it out when it suits you. The repository holds one small
package that rarely changes. Host it on a machine other than the central aptwarden
host. With [reprepro](https://salsa.debian.org/debian/reprepro) (or
[aptly](https://www.aptly.info/)), `/srv/reprepro/conf/distributions`:

```
Origin: aptwarden-local
Label: aptwarden-local
Codename: aptwarden
Architectures: amd64 arm64
Components: main
SignWith: REPO-KEY-FINGERPRINT
```

```sh
# each new, verified version; only --outdir is served by the web server
reprepro -b /srv/reprepro --outdir /var/www/apt includedeb aptwarden aptwarden-helper_5_all.deb
```

On each target, once: the repository's public key as
`/etc/apt/keyrings/aptwarden-repo.asc`, and

```
# /etc/apt/sources.list.d/aptwarden.sources
Types: deb
URIs: https://apt.example.org/
Suites: aptwarden
Components: main
Signed-By: /etc/apt/keyrings/aptwarden-repo.asc
```

```
# /etc/apt/preferences.d/aptwarden-repo: from this repository only aptwarden-helper
Package: aptwarden-helper
Pin: origin "apt.example.org"
Pin-Priority: 500

Package: *
Pin: origin "apt.example.org"
Pin-Priority: -1
```

The pin limits what the repository can do: even with its signing key, nobody can
install or upgrade any other package through it (a "newer libc", say). `origin` is the
host name from `URIs`.

```sh
apt update && apt install aptwarden-helper
```

New versions then arrive with the host's normal `apt upgrade`, or with
unattended-upgrades if you add `"o=aptwarden-local,n=aptwarden";` to
`Unattended-Upgrade::Origins-Pattern`. Thanks to the minimum helper versions, the
hosts need not update at the same time.

**Ansible:** with the repository above, or by copying the `.deb`:

```yaml
- hosts: aptwarden_targets
  become: true
  tasks:
    - name: our apt repository, limited to aptwarden-helper (files as above)
      ansible.builtin.copy:
        src: "apt/{{ item }}"
        dest: "/etc/apt/{{ item }}"
        mode: "0644"
      loop: [keyrings/aptwarden-repo.asc, sources.list.d/aptwarden.sources,
             preferences.d/aptwarden-repo]
    - name: aptwarden-helper from our apt repository
      ansible.builtin.apt:
        name: aptwarden-helper
        state: latest
        update_cache: true
    # or without a repository:
    # - ansible.builtin.copy: {src: aptwarden-helper_5_all.deb, dest: /var/cache/aptwarden-helper_5_all.deb}
    # - ansible.builtin.apt: {deb: /var/cache/aptwarden-helper_5_all.deb}
    - name: the central host's key
      ansible.posix.authorized_key:
        user: aptwarden
        key: "{{ aptwarden_central_key }}"
        key_options: 'restrict,from="192.0.2.5"'
        exclusive: true
```

#### Installer script

`aptwarden helper show --install` prints a self-contained script that installs everything
in one step. Run it as root on the target. The script:

- installs sudo if it is missing (and needrestart with `--with-needrestart`),
- writes helper and sudoers rule with the right owner and mode, and removes misnamed
  rule files (sudo silently ignores files with a dot in their name),
- validates the rule with `visudo` and checks the helper as user `aptwarden`,
- refuses to run where the `aptwarden-helper` package is installed; update the package
  instead.

It always installs the newest helper. It is idempotent, so you can run it again after an
update to refresh the helper.

```sh
# via SSH as root
aptwarden helper show --install | ssh root@TARGET sh
# or for a Proxmox container without root SSH, through the node
aptwarden helper show --install | ssh root@PVE-NODE pct exec VMID -- sh
```

#### needrestart

With `policy.restart: auto` (the default), install `needrestart` too, so that services
using an updated library are restarted. Without it, a patched host keeps running the
old code until the next restart. The package recommends it, so apt installs it unless
recommends are turned off. `--with-needrestart` makes the installer script take care of
it:

```sh
aptwarden helper show --install --with-needrestart | ssh root@TARGET sh
aptwarden helper show --install --with-needrestart | ssh root@PVE-NODE pct exec VMID -- sh
```

If installing a package fails, for example because of stale package lists, the
installer script runs `apt-get update` once and retries. This applies to sudo and needrestart.

needrestart needs no configuration. During a patch, aptwarden suppresses its apt hook
and runs it explicitly according to `policy.restart`. For your own `apt` runs it keeps
asking interactively as usual. `hosts check` shows `needrestart installed` once it is
there.

With `restart: auto`, needrestart restarts the services itself (`needrestart -r a`) and
follows its own rules: it leaves some services alone, such as dbus, the display manager
or anything systemd refuses to restart, and it also restarts containers it finds running
outdated libraries. aptwarden then asks it again and reports only what was really
restarted. Services that still need a restart are listed in a note of the patch result
(`services still need a restart: …`); restart them yourself or reboot the host.

### Proxmox API token

Use a dedicated user and a pool containing only the guests aptwarden may snapshot. The
token can do nothing else, so a test token can never touch production guests:

```sh
pveum role add AptwardenPatch --privs "VM.Audit,VM.Snapshot,VM.Snapshot.Rollback,VM.PowerMgmt"
pveum pool add aptwarden-prod
pveum pool modify aptwarden-prod --vms 101,102
pveum user add aptwarden@pve --comment "aptwarden patch automation"   # @pve: no shell login
pveum user token add aptwarden@pve central --privsep 1
# privilege separation: the token gets the intersection, so grant both
pveum acl modify /pool/aptwarden-prod --users aptwarden@pve --roles AptwardenPatch
pveum acl modify /pool/aptwarden-prod --tokens 'aptwarden@pve!central' --roles AptwardenPatch
```

`VM.Audit` also lets aptwarden read the guest's configuration: before it patches, it
checks that one of the guest's MAC addresses is on the host it reaches over SSH (only a
guest without network devices is compared by name). A `snapshot.vmid` of another guest
stops the run as `aborted`, and `hosts check` shows `snapshot NOT ready: … is not this
host`.

`token_id` in the configuration must match exactly, including the realm:
`aptwarden@pve!central` and `aptwarden@pam!central` are different tokens, and a
mismatch shows up as HTTP 401. Store the secret (the `value` printed once) on the
central host only:

```sh
install -d -m 750 -o root -g aptwarden /etc/aptwarden/credentials
( umask 077; nano /etc/aptwarden/credentials/proxmox-token )
chown aptwarden: /etc/aptwarden/credentials/proxmox-token
```

Get the API certificate fingerprint from *Node → System → Certificates*, or with
`openssl s_client -connect PVE:8006 </dev/null | openssl x509 -noout -fingerprint -sha256`.
Pin it after comparing it with the GUI.

### Configuration

```yaml
proxmox:
  url: https://192.0.2.9:8006
  node: pve1
  token_id: aptwarden@pve!central
  token_file: credentials/proxmox-token        # relative to /etc/aptwarden
  tls_fingerprint: "39:B8:6C:...:08:66"        # or ca_file for a CA-signed certificate

snapshots:
  keep: 7d                                     # aptwarden's own snapshots are deleted after this

policy:                                        # defaults for every host
  modes: [report]                              # add dry-run and/or patch per host
  auto_patch_severities: [critical, high]
  auto_patch_kev: true                         # KEV-listed: patch whatever the severity
  restart: auto                                # needrestart: auto | list | off
  reboot: never                                # never | if-required
  rollback: auto                               # auto | manual

hosts:
  - name: proxy01
    address: 192.0.2.10
    snapshot: {provider: proxmox, vmid: 101, type: lxc}   # type: lxc | qemu
    policy:
      modes: [report, dry-run, patch]
      window: ["Mon..Fri 02:00-04:00", "Sat 03:00-05:00"]
      timezone: Europe/Zurich                              # default: the central host's local time
    healthchecks:
      - systemd: nginx.service
      - http: https://proxy01.example.org/healthz
        expect_status: 200
      - tcp: 192.0.2.10:443
  - name: mail01
    address: 192.0.2.25
    snapshot: {provider: proxmox, vmid: 102, type: lxc}
    policy: {modes: [report, patch], rollback: manual, window: ["Sun 04:00-05:00"]}
    healthchecks: [{systemd: postfix@-.service}, {tcp: "192.0.2.25:25"}]
```

### Commands

```sh
aptwarden patch --dry-run [--host H]   # plan + simulation, installs nothing (ignores windows)
aptwarden patch [--host H]             # the real thing, inside the maintenance windows
aptwarden patch --ignore-window        # ... outside them, deliberately
aptwarden patch --host H --min-severity medium   # this run only: also patch medium (or low)
aptwarden patch --host H --all-severities        # this run only: every fixable finding
aptwarden patches [--host H]           # patch history
aptwarden rollback --host H            # roll back to the newest aptwarden snapshot (asks first)
                                       # exit 1: rollback failed or healthchecks still fail
aptwarden snapshots list               # snapshots aptwarden created
aptwarden snapshots cleanup [--dry-run]
aptwarden hosts check                  # also checks helper/sudo, snapshots, healthchecks
```

A dry run installs, snapshots and restarts nothing, but like a real run it first
refreshes the host's package lists (helper `update`, i.e. `apt-get update`), so the
plan and the simulation use current candidates.

`--min-severity` and `--all-severities` override `policy.auto_patch_severities` for one
manual run, e.g. to clean up a host completely. Everything else still applies: `modes`
must contain `patch`, and the window (unless `--ignore-window`), snapshot, simulation,
healthchecks, rollback policy and restrictions by definitions are unchanged. The run
and its patch history are marked with the override; the timer never uses these options.

`nothing-to-do` names the reason. For example, `25 fixable, none allowed by policy
(auto-patch: critical, high + KEV): 19 medium, 5 low, 1 unknown` means the fixable
findings are below the policy's threshold.

### Docker healthchecks

A `docker` check passes when the containers it names have been running for 10 seconds
without a restart and, if they have a Docker healthcheck, are `healthy`. `starting`
counts as not yet: while the only failures are containers whose healthcheck is still
starting, the retries go on for up to `health.starting` (default `5m`) more, since an
image may check only every minute (vaultwarden). Right after a start, a container that
crashes in a loop with a restart policy looks like any other; the 10 seconds catch it:

```yaml
healthchecks:
  - docker: web/nginx        # compose project/service
  - docker: web/*            # every service of the compose project
  - docker: vaultwarden      # a container by name
```

It reads the containers through the helper (`docker list`), so it needs helper 5 on the
host, but not `docker.enabled`. Use it on Docker hosts even without Docker updates: an
upgrade of `docker.io`, `docker-ce` or `containerd` restarts the containers, and a
container that does not come back then triggers the rollback like any failed check.

### Healthchecks from the central host or on the host

`http` and `tcp` checks run from the central host by default, so they see the service
the way clients do. With `on_host: true` they run on the target itself, over the
existing SSH connection, as the unprivileged `aptwarden` user and not through the root
helper. Then the central host needs nothing but SSH to the target, and no firewall
openings for the checked ports.

```yaml
healthchecks:
  - http: https://blog.example.org/
    on_host: true          # curl on the host, connected to 127.0.0.1
    contains: "</html>"
  - tcp: 127.0.0.1:53
    on_host: true
```

- **Host name, virtual host and TLS are kept.** An on-host HTTP check connects to
  `127.0.0.1` but keeps the URL's host name (`curl --resolve`), so virtual hosts, SNI and
  certificate checks behave as from outside.
- **curl is needed on the target** for HTTP checks; `hosts check` reports when it is
  missing. TCP checks only need bash.
- **The service sees `127.0.0.1` as the client.** IP allowlists, rate limits or fail2ban
  may answer differently than for real clients (e.g. 403 instead of 401). Adjust
  `expect_status` accordingly.
- **Weaker for network problems:** an on-host check does not notice a firewall or routing
  problem between clients and the host. For the question "did the update break the
  service?" it covers the same ground.

### Checking a site through an internal address (`connect_to`)

When a site's name resolves to a public IP the central host cannot reach (NAT, split
DNS), point the check at the internal address, typically the reverse proxy:

```yaml
healthchecks:
  - http: https://blog.example.org/healthz
    connect_to: 192.0.2.11          # also ip:port or [ipv6]:port
```

- **What changes:** only where the TCP connection goes. SNI, the `Host` header and the
  certificate check still use the name from the URL.
- **Only the original host is redirected.** A redirect to another host is resolved
  normally.
- **Default for several checks:** set `health.connect_to` globally or per host. A
  `connect_to` on the check wins.
- **With `on_host: true`:** `connect_to` replaces `127.0.0.1` (via
  `curl --connect-to`), but only when it is set on the check itself. The default from
  `health` never applies to on-host checks.
- **Shown in check names**, e.g. `http https://blog.example.org/healthz (via 192.0.2.11)`.

### Redirects and allowed networks

Checks come from the configuration, so their targets are trusted like the rest of it.
The checked service is not: a compromised web server could redirect the central host's
check to internal services (the Proxmox API, services on the central host itself).

```yaml
health:
  redirects: same-host          # default; any | none, also per check
  allowed_networks: [192.0.2.0/24, 2001:db8:10::/48]   # default []: no restriction
```

- **`redirects`:**
  - `same-host` follows only redirects to the URL's own host, e.g. `http://` to
    `https://`.
  - `any` follows every redirect.
  - `none` follows none.

  Only `http` and `https` are followed, at most 5 times. A redirect that is not followed
  is judged as the 3xx response it is: with `expect_status: 302` the check passes,
  otherwise it fails with `redirect to … not followed`. On-host checks follow the same
  rules.
- **`allowed_networks`:** checks from the central host connect only to addresses in
  these networks.
  - **Applies to:** HTTP and TCP checks, `connect_to` and every redirect.
  - **DNS rebinding:** a name is resolved once, the address checked, and the connection
    opened to exactly that address, so a second DNS answer cannot change the target.
  - **Proxies:** proxies from the environment are not used while the list is set.
  - **At config load:** addresses written as IPs (in the URL, `tcp` or `connect_to`)
    are checked already then. Host names are checked when the check runs.
  - **On-host checks are not restricted**; they run on the target itself.

### Timer and maintenance windows

Windows are wall-clock times in `policy.timezone`, an IANA name such as `Europe/Zurich`
(globally or per host). Without it they use the central host's local time, which in an
LXC is often UTC, so set it explicitly. Daylight saving time is handled:

- **Skipped hour (spring):** a window covering the hour that does not exist is shorter
  that night, or empty if it lies entirely inside that hour.
- **Repeated hour (autumn):** a window covering the hour that happens twice is open
  twice. The second pass finds nothing left to do.

`hosts check` shows the next window of every patch host in its time zone, and the status
page shows the windows with their time zone. Without `timezone`, both name the server's
zone: `(server local time, Europe/Zurich)`, from `$TZ` or `/etc/localtime`.

The patch timer runs hourly. Each host is only patched inside its window:

```sh
cp contrib/systemd/aptwarden-patch.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now aptwarden-patch.timer
```

Mails from patch runs:

- an immediate alert for anything that needs a human (rolled back, failed, ...), for a
  host that cannot be reached and for problems with the vulnerability sources
- what was patched, or a run that aborted for a new reason: by default
  (`notify.patch_summary: digest`) collected into the next report summary, under
  **Patch runs since the last summary**, with the count in its subject. With
  `patch_summary: immediate` each patch run that did something sends its own mail
  instead, which means one mail per maintenance window, and the patch run also alerts
  new critical/KEV findings and reminders for its hosts: those still open after
  patching.

Quiet hours cause no mail.

### Dependencies between hosts (`depends_on`)

A patch run processes its hosts one after another, in the order of the configuration.
`depends_on` names hosts that must be patched first:

```yaml
hosts:
  - name: wordpress01
    depends_on: [proxy01, pihole01]
```

- **Order:** dependencies in the same run are patched before the hosts that depend on
  them. Hosts without dependencies keep the configured order.
- **Failed dependency:** when a dependency ends the run `rolled-back`,
  `needs-manual-rollback`, `failed`, `rollback-failed` or `aborted`, its dependents are
  skipped with the reason `dependency proxy01 rolled-back`. They are not touched and
  cause no alert of their own; the dependency's alert covers it. This carries on to
  hosts depending on a skipped one.
- **Patch history:** a skipped dependent is stored with status `skipped` and its reason,
  so `aptwarden patches` and the status page show that it was left out on purpose. A
  skip does not replace the host's last patch run: the status page, `last_patch` in
  `status.json`, the snapshot cleanup and the check for repeated aborts all use the
  last run that actually ran. Hosts skipped for their window or modes are not stored.
- **Dependency not in the run:** outside its window, without `patch` in its modes or not
  selected with `--host`, it does not hold anything back; the host is patched as usual.
- **Dry run:** `aptwarden patch --dry-run` shows the patch order and which hosts would be
  skipped if a dependency fails.

Unknown host names, a host depending on itself, and cycles are configuration errors.

A dependent host starts only after its dependency has passed its own healthchecks. For
dependencies that may reboot (`reboot: if-required`; DNS such as Pi-hole, the reverse
proxy), separate windows are still the recommended setup: give them their own window,
apart from the hosts behind them. A reboot then interrupts the services behind them on
its own, and problems that show only hours later turn up before the hosts behind them
are patched. An unimportant host patched a day earlier works the same way as a canary
for bad package updates.

## Status page

After every `report` and `patch` run, aptwarden writes a static, read-only HTML page:
`/var/lib/aptwarden/www/index.html` by default. A host a patch run changed shows its
findings after patching (see [Patching](#patching)). It contains:

- totals, then a **Needs attention** block right below them (see below)
- a table of all hosts (modes, fixable, critical, high, KEV, last scan, last patch run
  that ran; a skip because a dependency failed does not count), with a `reboot` badge
  next to the scan status while the host's last scan found a pending reboot
  (`/run/reboot-required`); hovering it names the packages that asked for it,
  sorted by risk: hosts with errors first (failed scan, or a last patch run listed
  below), then by the number of fixable known exploited, critical and high
  vulnerabilities, then by name
- per host its policy, as configured when the page was generated, with its maintenance
  windows in the host's own time zone
- for hosts with `patch` in `policy.modes`, in the table and in the host's details: the
  start of the next maintenance window and what it would patch (see below)
- per host: the fixable packages, every vulnerability (collapsible: ID, severity, CVSS,
  fixed version or status), the patch history and aptwarden's snapshots. The details
  of each host are collapsed; a link to a host (from the hosts table, Needs attention
  or Vulnerabilities) opens them, in Chrome 97, Firefox 148 (ESR 153) and Safari 26.2
  or later. Older browsers do not open them; click the host's line in Host details.
- per host: a small chart of the fixable vulnerabilities over the stored scans (total,
  critical and high), with the period it covers; hovering a point shows its values (see
  below)
- per host: the latest healthcheck results, ✓ or ✗ with the detail for each check. They
  come from the newest patch run that ran checks: the results after patching (or after
  the rollback), else those before patching, with the run and its time. Dry runs are not
  stored, so they do not appear here
- the state of the data sources and definitions, including rejected releases
- at the end, **Vulnerabilities**: every vulnerability listed in a host's details, once
  (see below)

**Needs attention** lists, worst first, everything that needs a human. Each host links
to its details:

- hosts whose last patch run ended `needs-manual-rollback`, `rollback-failed` or `failed`
  (`rolled-back` is not listed: the host is back on its snapshot. An `aptwarden
  rollback` also ends as `rolled-back` and clears the entry)
- hosts whose last scan failed
- hosts with fixable vulnerabilities in a repository their apt sources lack, e.g.
  "web01: apt sources lack trixie-security · 12 fixable vulnerabilities cannot be
  installed" (see [Missing security sources](#missing-security-sources))
- fixable known exploited (KEV) vulnerabilities, one entry per vulnerability and
  package with all hosts that have it, e.g. "KEV CVE-2026-10 critical in brotli, fixed
  in 1.1.0-2+deb13u1 — web01, web02". If the hosts need different fixed versions (for
  example on different releases), the version is given per host.
- hosts whose last patch runs were `aborted` at least twice in a row, with the reason.
  An abort with the same reason as the previous run sends no further mail, so the page
  keeps them visible.

When none of this applies, the block says "Nothing needs attention".

**Vulnerabilities** has one row per vulnerability with its ID, severity, CVSS score, KEV
badge, description and the hosts that have it. The ID links to the Debian security
tracker, or to Ubuntu's CVE or notice page where every host listing it runs Ubuntu.
The host tables and the Needs attention block show no descriptions: their
vulnerability IDs link to this row instead, so a description shared by many hosts is
on the page only once. Where the hosts' data differ, the row shows the highest severity
and score. The section is not collapsible, so these links always land on the row.
Up to 6 hosts are named; with more, the cell reads `all 40 hosts`, `all 40 hosts except
web07` (up to 3 named) or a collapsed list such as `12 hosts`.

The page is always rendered from the stored state of every configured host, so a patch
run of one host does not hide the others. It has no JavaScript and no forms. A
Content-Security-Policy forbids scripts and external resources, and all external text
(CVE descriptions etc.) is escaped. aptwarden itself runs no web server.

To publish the page, use your existing web server, LAN-only and with a password: the
page lists your hosts' open vulnerabilities. [contrib/publish/](contrib/publish/README.md)
contains a complete setup:

- **Push on change:** a systemd path unit on the central host pushes the page whenever
  it changes, over SSH with a dedicated key.
- **Restricted key:** on the web server, `rrsync -wo` limits the key to writing into
  one directory (any file in it, not only the two). The web server gets no access to
  the central host.
- **nginx location:** `satisfy all` with an IP allowlist, Basic Auth and the same CSP
  as the page.

```yaml
status_page:
  enabled: true          # default
  path: null             # default: <state_dir>/www/index.html
  mode: "0640"           # e.g. "0644" if another local user serves it
```

**Next patch run** shows the start of the next window in the host's time zone (`open now`
inside a window, `any time` without windows) and a preview such as `would patch: openssl,
inetutils (2 critical, 1 high)`: the source packages and the number of vulnerabilities per
severity. The preview applies the planner's selection to the fixable findings of the last
scan: `auto_patch_severities`, `auto_patch_kev`, definitions restricting a vulnerability
to `report`, `block` definitions covering the fixed version, and fixes only in a
repository the host's apt sources lack (both listed as held back). It
reads only `state.db`, with no SSH connection and no apt simulation, so the patch run can
still hold back a package once it sees the apt candidates (mirror behind, blocked
candidate). Changes after the last scan appear with the next report run. In the hosts
table, a preview of more than 3 packages names the first 3 and counts the rest, e.g.
`openssl, curl, tar +9 more (4 critical, 11 high)`; hovering shows the full list, and the
host's details list every package.

**Fixable over time** is an inline SVG, so it needs no script and no external resource;
its colours follow the light or dark theme. Failed scans are left out. The chart shows
what `state.db` still holds: `keep_runs` (default 100) counts *every* run, including the
hourly patch runs, so with the patch timer 100 runs are about four days. For a longer
history, raise it, e.g. `keep_runs: 2000` for about 80 days; `state.db` then grows by
the findings of every stored scan.

Times on the page (scans, patch runs, snapshots, data sources, when it was generated)
are shown in the global `policy.timezone` with the zone's abbreviation, e.g.
`2026-11-02 07:00 CET` in winter and `2026-10-23 08:00 CEST` in summer. Without it, they
use the central host's local time zone; the page header names the zone used.

`aptwarden status --format html` prints the page to stdout.

### status.json for monitoring

Next to `index.html`, aptwarden writes `status.json`, also atomically and with the same
`mode`. It contains only numbers and states: host names, but no package names,
vulnerability texts or addresses.

```json
{"generated_at": "2026-11-02T06:00:12Z", "last_run": "20261102T060001Z-3f9a",
 "hosts": 7, "hosts_failing": 0, "fixable": 12, "critical": 0, "high": 3, "kev": 0,
 "needs_attention": 0, "not_scanned": 0, "reboot_required": 1, "image_updates": 2,
 "aptwarden": "0.13.0",
 "hosts_detail": [{"name": "web01", "scan_ok": true, "scanned_at": "2026-11-02T06:00:05Z",
                   "last_patch": "patched", "last_patch_at": "2026-10-30T02:00:41Z",
                   "fixable": 2, "critical": 0, "high": 1, "kev": 0,
                   "needs_attention": 0, "reboot_required": true,
                   "image_updates": 2}]}
```

- Times are UTC in ISO 8601.
- `hosts` counts scanned hosts, `not_scanned` the configured hosts never scanned.
- `needs_attention` counts the problems in the **Needs attention** block per host: a
  KEV entry listing three hosts counts three, the same as before KEV entries were
  grouped, so existing monitoring rules keep working. Per host, it is the number of
  problems that host has.
- `scan_ok` is `false` when the latest scan failed and `null` before the first one.
- `reboot_required` is `true` while the host's last successful scan found a pending
  reboot, `null` before the first scan; at the top it counts these hosts. It is not a
  problem in **Needs attention**: with `reboot: never` a pending reboot after a kernel or
  libc update is normal until someone reboots the host.
- `image_updates` counts the host's containers with a newer image for their tag (see
  [Docker containers](#docker-containers)); `null` for hosts without `docker.enabled`
  or whose Docker inventory failed. At the top it is the sum.

The publish unit pushes it together with the page.

**Uptime Kuma**, with a monitor of type *HTTP(s) - Json Query* on
`https://proxy.example.org/aptwarden/status.json`:

- Under *Authentication*, choose *HTTP Basic Auth* with the nginx credentials. The
  Uptime Kuma host must be in the location's `allow` list.
- **Freshness:** set the *Json Query* to
  `($millis() - $toMillis(generated_at)) < 2 * 3600 * 1000` and the *Expected Value* to
  `true`. With the hourly patch timer the file is at most about an hour old. With only
  the daily report timer, allow 26 hours (`26 * 3600 * 1000`). A stale file means the
  timers or the publish push stopped.
- **Nothing to do:** a second monitor with the *Json Query* `needs_attention = 0` and the
  *Expected Value* `true`.

Uptime Kuma 2.x shows the query as *Json Query Expression* with a *Condition*: keep `==`
and `true`. Both expressions are [JSONata](https://jsonata.org/).

## Usage

```
aptwarden report                       inventory, match, store and print a report
aptwarden report --host web01 --cves   one host, every vulnerability per package
aptwarden report --all                 include vulnerabilities without an available fix
aptwarden report --format json         complete machine-readable result
aptwarden report --offline             no network for vulnerability data, cache only
aptwarden status                       latest stored results, no scanning
aptwarden status --format html         the status page on stdout
aptwarden hosts check [--accept-new]   connectivity and inventory test
aptwarden sources refresh [--force]    update the cached feeds
aptwarden config check [--dump]        validate (and print) the configuration
aptwarden notify test                  send a test notification
aptwarden defs sync | list | validate  custom definitions
aptwarden patch [--dry-run]            patch (see Patching)
aptwarden rollback --host H            roll back to aptwarden's snapshot
aptwarden snapshots list | cleanup     aptwarden's snapshots
aptwarden patches                      patch history
aptwarden helper show [--install [--with-needrestart]]   the helper or its installer
```

Example (shortened):

```
web01  192.0.2.10  Debian 13.1 (trixie)  249 packages  scanned 2026-10-22T13:18:35+00:00
  fixable now: 258 vulnerabilities in 28 packages  [critical 10 · high 81 · medium 75 · low 22 · unknown 70]  KEV 1
  not fixable: fix pending 0 · no fix 236 · undetermined 1

  SEVERITY  PACKAGE     INSTALLED        FIXED                VULNS  TOP
  critical  inetutils   2:2.6-3          2:2.6-3+deb13u3      4      CVE-2026-24061 9.8 KEV
  critical  openssl     3.5.1-1+deb13u1  3.5.7-1~deb13u3      57     CVE-2026-63073 9.8
  high      openssh     1:10.0p1-7       1:10.0p1-7+deb13u3   8      CVE-2026-35385 7.5
  … 14 more fixable packages below high (--min-severity low to show)
```

- **FIXED** is the version that fixes every listed vulnerability of the package.
- **Hidden rows:** the text report hides fixable packages below `report.min_severity`.
  Packages with a KEV entry or without any score are always shown.
- **JSON** output (`--format json`) always contains everything.

**Exit codes:**

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | a host or a data source failed, or a patch failed or was aborted |
| 2 | configuration or usage error, or run as root on directories owned by the service user |

## Files

| Path | Content |
|---|---|
| `/etc/aptwarden/config.yaml` | configuration |
| `/var/lib/aptwarden/state.db` | run history, findings, first/last seen |
| `/var/lib/aptwarden/www/index.html` | static status page |
| `/var/cache/aptwarden/cache.db` | feed cache, about 100 MB, safe to delete |
| `/var/cache/aptwarden/definitions.git` | mirror of the definitions repository |
| `/etc/aptwarden/credentials/` | secrets (Proxmox token, NVD key, SMTP password) |
| `/etc/aptwarden/ssh/` | SSH keys: `id_ed25519` (targets), `publish_ed25519` (status page) |
| `/etc/aptwarden/allowed_signers` | keys trusted for signed definition releases |
| `/etc/aptwarden/publish.env` | `PUBLISH_TARGET` for the status page push |
| `/var/lib/aptwarden/known_hosts` | SSH host keys of the targets |
| `/usr/local/lib/aptwarden/aptwarden-helper` | target hosts: the root helper (a link with the package) |
| `/usr/lib/aptwarden/aptwarden-helper` | target hosts: the root helper from the `aptwarden-helper` package |
| `/etc/sudoers.d/aptwarden` | target hosts: the sudo rule for the helper |

## Known limitations

- **Matching is per source package, like debsecan.** When a vulnerability affects only
  one binary of a source package (e.g. `inetutils-telnetd`), every installed binary of
  that source is reported.
- **Fix availability comes from the Debian tracker and, for Ubuntu Pro, from OSV.**
  aptwarden checks that the host's sources include the repository with the fix (see
  [Missing security sources](#missing-security-sources)), but not whether a mirror is
  up to date or a package is pinned away.
- **Ubuntu depends on OSV being reachable,** and Ubuntu's "needs triage" and "deferred"
  are both reported as `no-fix` (only Canonical's much larger VEX data tells them
  apart).
- **No CVSS v4 calculation yet:** v4-only CVEs need NVD for a score.
- **Docker:** aptwarden does not scan images for vulnerabilities yet (planned with
  Trivy) and cannot ask private registries. A rollback without a snapshot does not
  revert data in volumes.
- **PVE nodes are report-only by design:** Proxmox requires `apt full-upgrade`, and
  a node cannot snapshot itself.
- **`enforce_block: pin` pins only what apt already lists:** a blocked version
  published after the last scan can be installed until the next report run pins it.
- **`depends_on` only orders hosts within one patch run,** it does not link runs or
  windows, see [Dependencies between hosts](#dependencies-between-hosts-depends_on).

## Development

```sh
python3 -m venv --system-site-packages .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/pytest                 # unit tests, offline, fixtures only
.venv/bin/ruff check src tests tools
```

- **Fixtures** in `tests/fixtures` are real data: `dpkg-query` output of a Debian 13.1
  container, os-release of Ubuntu 24.04 and 26.04, a trimmed tracker snapshot, and OSV
  (Debian and Ubuntu) and NVD responses.
  `tools/gen_debversion_cases.py` regenerates the version comparison table with dpkg as
  the oracle.
- **Integration tests** run against disposable hosts only. Never point them at
  production.
  - **Inventory over SSH:**

    ```sh
    APTWARDEN_IT_HOSTS="aptwarden@192.0.2.21,aptwarden@192.0.2.22" \
    APTWARDEN_IT_NETWORK=1 \
        .venv/bin/pytest -m integration tests/integration/test_live_hosts.py
    ```

  - **Live patching** against Proxmox test guests: snapshot roundtrip, dry run, a real
    patch with an injected healthcheck failure and the automatic rollback. Run it
    where the config and the token are readable, e.g. on a test central host as the
    aptwarden user. A guest is only used if its VMID is listed and Proxmox reports
    its hostname as the configured host name:

    ```sh
    APTWARDEN_IT_CONFIG=/etc/aptwarden/config.yaml APTWARDEN_IT_VMIDS=9001,9002 \
        python3 -m pytest -m integration -o addopts= tests/integration/test_patch_live.py
    ```

CI runs the unit tests on Python 3.11 to 3.13, and in `debian:12` and `debian:13`
containers with Debian's packages only.

**Releases:** the version lives only in `src/aptwarden/__init__.py` (`pyproject.toml`
reads it from there). Raise the minor version for new features or changes to the
configuration or `status.json`, the patch version for fixes, then tag the commit,
signed so that installations can verify it:

```sh
git -c gpg.format=ssh -c user.signingkey=~/.ssh/release_ed25519.pub tag -s -m v0.13.0 v0.13.0
git push origin v0.13.0
```

Once all checks of the tag passed, CI creates the GitHub release with the helper
package, the SBOM and `SHA256SUMS`. Check the package against a local build from the
tag (`tools/build-helper-deb`, needs dpkg-deb), then sign the checksums with the
release key and add the signature to the release:

```sh
curl -fsSLO https://github.com/ramhee98/aptwarden/releases/download/v0.13.0/SHA256SUMS
grep aptwarden-helper_ SHA256SUMS        # same as sha256sum of the local build
ssh-keygen -Y sign -f ~/.ssh/release_ed25519 -n aptwarden-release SHA256SUMS
gh release upload v0.13.0 SHA256SUMS.sig  # or attach it on the release page
```

CI also runs [bandit](https://bandit.readthedocs.io/) and CodeQL on `src`,
[pip-audit](https://pypi.org/project/pip-audit/) on the dependencies (on every push and
weekly), ShellCheck on the root helper, zizmor on the workflow and gitleaks on the
history; see [SECURITY.md](SECURITY.md#security-checks-in-ci). It builds the helper
package (`tools/build-helper-deb`, twice to check that the build is reproducible) and
installs, upgrades and removes it in a Debian 13 container
(`contrib/deb/test-helper-deb`). For release tags it attaches a CycloneDX SBOM (`sbom`
artifact) and the helper package (`aptwarden-helper-deb` artifact), and publishes both
as a GitHub release (job `release`, the only job with write access). A change to the
helper or to `contrib/deb/` raises `HELPER_VERSION`, which is also the package version. Dependabot keeps the pinned action SHAs
and the hash-pinned CI tools current, proposing a new version only once it is a week
old (security updates right away).

## Security

[SECURITY.md](SECURITY.md) covers how to report a vulnerability, the threat model, the
minimum privileges for SSH and Proxmox, the residual risks of snapshots and rollbacks,
and the safe defaults with the settings that weaken them.

## License

MIT, see [LICENSE](LICENSE).
