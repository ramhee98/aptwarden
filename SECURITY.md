# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security → Report a
vulnerability** on <https://github.com/ramhee98/aptwarden>. Do not open a public issue.
Include the version (`aptwarden version`), what an attacker needs (network position,
access to which host or file) and, if possible, a way to reproduce it.

You get an answer within a week. Fixes are released as a new version. The advisory
names the first fixed version, and credits you if you like.

Only the latest release is supported.

## Threat model

aptwarden runs on one central host. From there it reads package lists of Debian and Ubuntu hosts
over SSH and, for hosts that allow it, installs security updates with a Proxmox snapshot
as a safety net.

| Component | Trusted for | If it is compromised |
|---|---|---|
| **Central host** (aptwarden user, `/etc/aptwarden`) | everything below: SSH key, Proxmox token, SMTP credentials, configuration | An attacker can upgrade, restart, reboot or roll back every patch host, and snapshot and roll back every guest in the Proxmox pool. Protect it like a configuration management server. |
| **Configuration** | targets of healthchecks, URLs of data sources, hosts, policies | Writable only by root. It is trusted like code, see [Configuration](#configuration). |
| **Target hosts** | their own package list and service state | A host can lie about its packages, so its report is wrong. It cannot run code on the central host: output is parsed, never executed. A hostile web service on it is handled by the healthcheck redirect rules. |
| **Root helper** on target hosts | the only thing sudo allows | Fixed subcommands. Arguments are validated as `package=version`. `install` simulates first and installs only if apt would install exactly the named packages and versions and remove nothing. Simulation and install are two apt runs, so the central host also compares the installed packages before and after and rolls back any other change. `pin` writes only its own file in `/etc/apt/preferences.d`, with priority -1 for the named versions: it can keep a version out but never force one in. Package maintainer scripts still run as root, so the trust in the host's apt sources stays as it is. Release updates (`patch_scope: release`) use the same `install`, so they need no other helper privileges. The central host cannot install or replace the helper, see [Distributing the helper](#distributing-the-helper). |
| **Proxmox API** | snapshots and rollbacks of the pool's guests | The certificate fingerprint is pinned. The token is limited to one pool and four privileges, see [Minimum privileges](#minimum-privileges). |
| **Data sources** (Debian tracker, OSV, NVD, CISA KEV) | vulnerability data | Bad data causes wrong reports and wrong patch selection, but cannot run code. Responses are limited in size (256 MiB received and 256 MiB decompressed, read in blocks), and only `http(s)` URLs are used. Only fixed versions from the host's own apt sources are ever installed. |
| **Definitions repository** | overriding source data (`not-affected`, `block`, `auto-patch`) | Only tags signed by a key in `allowed_signers` are accepted, never older than the accepted commit. The archive is read with limits: 32 MiB, 5000 entries, 256 KiB per file, 16 MiB in total. No symlinks, no YAML aliases. A stolen signing key can hide vulnerabilities or block fixes, so keep it offline. |
| **Status page web server** | serving the status page | The central host pushes `index.html` and `status.json` with a key that `rrsync -wo` limits to writing into one directory. A compromised central host can therefore put any file there, served under `/aptwarden/` with a CSP that blocks scripts, but cannot read or write anything else. The web server has no access to the central host. The page lists open vulnerabilities, so serve it LAN-only with a password. |

**Release updates and other repositories:** with `patch_scope: release`, aptwarden
installs only versions that every offering repository's Release data marks as the
host's own release (`o=Debian` and the codename, or `o=Ubuntu` and the suite). Those
fields are written by whoever runs a repository, so a third-party repository configured
on the host could claim them, as it can for unattended-upgrades' origin patterns. Its
signing key is already trusted for root by apt; limit such repositories with apt
pinning (see the README's local repository example) so they can only serve their own
packages.

**Out of scope:** an attacker who is already root on the central host, a malicious
Debian or Ubuntu mirror (apt's signature checks apply) and denial of service by the configured
data sources beyond the size limits.

## Minimum privileges

**SSH user on target hosts:**
- `aptwarden`, a normal user.
- Its key is restricted with `restrict,from="CENTRAL_IP"` in `authorized_keys`.
- Report-only hosts need no sudo at all.
- Patch hosts allow exactly one command in sudoers:
  `aptwarden ALL=(root) NOPASSWD: /usr/local/lib/aptwarden/aptwarden-helper`.
  The `aptwarden-helper` package allows the same helper under its two paths,
  `/usr/lib/aptwarden/aptwarden-helper` and the link to it at the old path.
- `aptwarden helper show --sudoers` prints the rule, and `--install` sets everything
  up; or install the package. See the README, "Target hosts: helper and sudo".

**Host keys:**
- `strict_host_key_checking: yes`, with aptwarden's own `known_hosts` file.
- New hosts are added once with `hosts check --accept-new`.
- `ssh.options` cannot weaken this. Only an allowlist of options is accepted: ProxyJump,
  algorithms, keepalives and similar. Host key checking, identities and multiplexing
  cannot be overridden, and neither can options that run commands, such as
  `ProxyCommand`.

**Proxmox token:**
- A dedicated user `aptwarden@pve`, with no shell login.
- A token with privilege separation.
- A role with `VM.Audit, VM.Snapshot, VM.Snapshot.Rollback, VM.PowerMgmt`. The last one
  is needed to start a container after a rollback.
- Granted on one pool that contains only the guests aptwarden may patch.
- A test token in its own pool can never touch production guests.

**Files on the central host:**
- `/etc/aptwarden/credentials/*` mode 0600, owned by aptwarden. The directory is 0750,
  root:aptwarden.
- The SSH key lives in `/etc/aptwarden/ssh/`, mode 0700.
- aptwarden refuses to run as root where that would leave root-owned state behind.

**Status page publishing:** a separate SSH key, limited on the web server to
`rrsync -wo` into one directory.

## Distributing the helper

The helper is the one program aptwarden may run as root on a target, so whoever can
replace it is root there. aptwarden therefore gives the central host **no** way to
install or update it:

- **No update command.** The helper has fixed subcommands; none writes code or
  replaces the helper. `install` only installs `package=version` pairs from the host's
  own apt sources (see the root helper above), so the central host can pick versions
  but cannot bring its own packages.
- **Updates come through the host's own channels:** the `aptwarden-helper` package
  from an apt repository the host trusts (`Signed-By`) or from configuration
  management, or the installer script run by an administrator. A self-update signed by
  the central host was rejected: it would rebuild package management, and a compromise
  of its signing key would be root on every host.
- **No project-run apt repository.** Whoever signs a repository the targets trust is
  root on them. A public aptwarden repository would make the project's signing key that
  key for every fleet, so there is none. Operators host the package in their own
  repository (or configuration management), add each version after verifying it, and
  sign it with their own key.
- **Keep those channels off the central host.** Whoever controls the apt repository's
  signing key or the configuration management is root on every host that uses it. Do
  not run them on the central aptwarden host and do not give it their keys or
  credentials; otherwise a compromised central host would be root everywhere, which
  the helper design exists to prevent.
- **Limit the repository to the helper.** The README's apt setup pins every package of
  that repository except `aptwarden-helper` to priority -1, so even its signing key
  cannot bring in or upgrade any other package.
- **Verify the package.** Each GitHub release has the package, `SHA256SUMS` and
  `SHA256SUMS.sig`, an SSH signature (namespace `aptwarden-release`) by the release key
  that also signs the tags; verify it with `ssh-keygen -Y verify` and the
  `release_signers` file. The release itself is created by CI, the only job with write
  access, and only after all checks of the tag passed; the signature is added by the
  maintainer after comparing the package with a local build. Without the signature:
  the build is reproducible, so a package built from the verified tag with
  `tools/build-helper-deb` has the same checksum. Workflow artifacts are not signed and
  expire.
- **What the package does as root:** its postinst creates the user `aptwarden` if it is
  missing (no key, so no login), writes `/etc/sudoers.d/aptwarden` (0440) only after
  `visudo -c` accepts it, and links `/usr/local/lib/aptwarden/aptwarden-helper` to the
  packaged helper. It replaces only a helper left there by the installer script, and
  only in root-owned directories that nobody else can write to; anything else at that
  path is left alone and not allowed in sudoers. Removing the package deletes the rule
  and the link.
- **One version, one content.** The package version is the helper version, and a test
  fails if the packaged files change without a new version, so a repository never
  holds two different packages under one version.

## Snapshots and rollbacks: residual risks

- **A rollback loses data.** Everything written on the guest since the snapshot is gone:
  mail, database rows, uploads, logs.
  - Use `rollback: manual` for hosts where that matters (mail servers, shops,
    anything with user content). aptwarden then alerts and leaves the decision to you
    (`aptwarden rollback --host …`).
- **Snapshots without RAM state** (`snapshots.vmstate: false`, the default): after a
  rollback the guest boots from the disk state. Services restart, and connections and
  in-flight work are lost.
- **Snapshots cost storage** until `snapshots.keep` (default 7 days) removes them.
  - **Full storage:** a snapshot can fail on full storage, and the patch run then
    aborts before changing anything.
  - **External snapshots:** aptwarden deletes only snapshots it created itself (`aptw_…`
    names recorded in `state.db`).
- **Snapshots contain secrets.** They hold everything that was on the guest at that
  time. Whoever can read the Proxmox storage can read them.
- **A rollback is not a security fix.** It restores the vulnerable versions. The next
  run tries again, and the finding stays open and reported.
- **Healthchecks decide.** A check that passes although the service is broken keeps a
  bad update; one that fails although the service works causes a needless rollback.
  Check what users see (HTTP with `contains`), not only that a unit runs.
- **Without a snapshot provider** patching is refused unless
  `allow_without_snapshot: true`. With it, a failed update has no automatic way back.

## Configuration

The configuration decides which hosts are contacted, which URLs are fetched and which
addresses healthchecks connect to. Keep it root-owned and not writable by the aptwarden
user:

```sh
chown root:aptwarden /etc/aptwarden/config.yaml && chmod 640 /etc/aptwarden/config.yaml
```

Safe defaults and the settings that weaken them:

| Setting | Default | Weakens it |
|---|---|---|
| `ssh.strict_host_key_checking` | `yes` | `accept-new` (trust on first use) |
| `ssh.options` | `{}` | only allowlisted options are accepted |
| `policy.modes` | `[report]` | `patch` per host |
| `policy.auto_patch_severities` | `[critical, high]` | more severities |
| `policy.allow_without_snapshot` | `false` | `true`: patching without a way back |
| `policy.patch_scope` | `security` | `release`: every pending update of the host's own release, not only vulnerability fixes. Larger transactions; refused without a snapshot provider |
| `policy.allow_extra_upgrades`, `allow_new_packages` | `false` | `true`: upgrades outside the plan |
| `policy.rollback` | `auto` | `manual` keeps a failed state and alerts instead |
| `policy.reboot` | `never` | `if-required` |
| `health.redirects` | `same-host` | `any` |
| `health.allowed_networks` | `[]` (no restriction) | set it to restrict checks from the central host |
| `sources.custom.ref` | `signed-tags` | `branch`: no signature check (forks and testing only) |
| `proxmox` TLS | certificate checked against the system CAs, `ca_file` or the pinned `tls_fingerprint` | cannot be turned off |
| `notify.email.security`, `tls_verify` | `starttls`, `true` | `none` (refused with a `username`: no password without TLS), `false` |
| `status_page.mode` | `0640` | `0644` |

## Security checks in CI

The CI workflow runs these checks:
- **Unit tests,** including the security regression tests: size limits for HTTP and
  definitions archives, YAML aliases, protected ssh options, ssh quoting, healthcheck
  redirects and allowed networks, the root helper against a fake apt-get, and
  OpenPGP-signed definition tags.
- **[bandit](https://bandit.readthedocs.io/)** and
  **[CodeQL](https://codeql.github.com/)** (`security-extended`) on the code.
- **[pip-audit](https://pypi.org/project/pip-audit/)** on the dependencies, on every
  push and weekly.
- **[ShellCheck](https://www.shellcheck.net/)** on the root helper, the generated
  installer and the package's maintainer scripts.
- **The helper package** is built twice (the build must be reproducible), then
  installed, upgraded over a manual installation and removed in a Debian 13 container.
- **[zizmor](https://docs.zizmor.sh/)** on the workflow itself, and
  **[gitleaks](https://github.com/gitleaks/gitleaks)** on the whole git history.

Release tags get a CycloneDX SBOM and the helper package, published as a GitHub release
with their checksums by the only job with write access. Actions are pinned to commit SHAs, and checkouts
keep no credentials. bandit, pip-audit and zizmor are installed from
`.github/requirements-ci.txt`, pinned with hashes. Dependabot keeps both current. It
proposes a new version only once it is 7 days old, by when compromised or broken
releases are usually found and pulled; security updates come right away.
