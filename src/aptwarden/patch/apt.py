"""Parsing apt output and checking a simulation against the plan."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_INST = re.compile(r"^Inst (\S+) (?:\[(\S+)\] )?\((\S+) ")
_REMV = re.compile(r"^Remv (\S+)(?: \[(\S+)\])?")


def base_name(package: str) -> str:
    """libssl3t64:amd64 -> libssl3t64 (apt -s prints names without arch)."""
    return package.split(":", 1)[0]


def parse_policy(text: str) -> dict[str, str | None]:
    """``apt-cache policy pkg...`` -> {package: candidate or None}."""
    result: dict[str, str | None] = {}
    current = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            current = line[:-1]
            result[current] = None
        elif current and line.strip().startswith("Candidate:"):
            value = line.split(":", 1)[1].strip()
            result[current] = None if value == "(none)" else value
    return result


# One package file in ``apt-cache policy``, e.g.
# " 500 http://deb.debian.org/debian trixie/main amd64 Packages", and its Release data:
# "     release v=13.7,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64"
_PACKAGE_FILE = re.compile(r"^ (-?\d+) (\S.*)$")
_RELEASE = re.compile(r"^ {5}release (.*)$")
# In the version table of ``apt-cache policy pkg``: "     3.0.4 500" or " *** 3.0.3 500",
# then the package files offering that version, indented by 8.
_TABLE_VERSION = re.compile(r"^ (?:\*\*\*|   ) (\S+) (-?\d+)$")
_TABLE_FILE = re.compile(r"^ {8}(-?\d+) (\S.*)$")
DPKG_STATUS = "/var/lib/dpkg/status"


def parse_package_files(text: str) -> dict[str, dict[str, str]]:
    """``apt-cache policy`` without arguments -> {package file: Release fields}, e.g.
    {"http://deb.debian.org/debian trixie/main amd64 Packages": {"o": "Debian",
    "n": "trixie", "a": "stable", ...}}. A file without a release line (flat
    repositories without a Release file) maps to {}."""
    files: dict[str, dict[str, str]] = {}
    current = None
    for line in text.splitlines():
        if line.startswith("Pinned packages:"):
            break
        if m := _PACKAGE_FILE.match(line):
            current = m.group(2).strip()
            files.setdefault(current, {})
        elif current and (m := _RELEASE.match(line)):
            fields: dict[str, str] = {}
            last = None
            for part in m.group(1).split(","):
                key, sep, value = part.partition("=")
                if sep and key.isalpha():
                    fields[key] = value
                    last = key
                elif last:  # a comma inside a value
                    fields[last] += "," + part
            files[current] = fields
    return files


def parse_version_table(text: str) -> dict[str, dict[str, list[str]]]:
    """``apt-cache policy pkg...`` -> {package: {version: [package files offering it]}}.
    The dpkg status file is left out: it only says that the version is installed."""
    result: dict[str, dict[str, list[str]]] = {}
    pkg = version = None
    for line in text.splitlines():
        if line and not line[0].isspace() and line.endswith(":"):
            pkg, version = line[:-1], None
            result[pkg] = {}
        elif pkg is None:
            continue
        elif m := _TABLE_VERSION.match(line):
            version = m.group(1)
            result[pkg].setdefault(version, [])
        elif version and (m := _TABLE_FILE.match(line)):
            source = m.group(2).strip()
            if source != DPKG_STATUS:
                result[pkg][version].append(source)
    return result


def own_release_suites(distro: str, codename: str) -> tuple[str, frozenset[str]]:
    """The Release field to compare and the suites of the host's own release. Debian
    compares the codename (``n``), since the suite (``a=stable``) moves on with the next
    release; trixie-security's Release file says ``n=trixie-security``. Ubuntu's Release
    files say ``n=noble`` for every pocket, so there the suite (``a``) counts."""
    if distro == "ubuntu":
        return "a", frozenset({codename, f"{codename}-updates", f"{codename}-security"})
    return "n", frozenset({codename, f"{codename}-updates", f"{codename}-security"})


# Ubuntu Pro: Canonical's ESM pockets (esm-infra, esm-apps) of the same release.
_UBUNTU_PRO = {"UbuntuESM": ("infra",), "UbuntuESMApps": ("apps",)}


def own_release(fields: dict[str, str], distro: str, codename: str) -> bool:
    """Whether a package file belongs to the host's own release: Debian or Ubuntu
    itself (and Ubuntu Pro), release, -updates or -security. Not backports,
    proposed-updates, -proposed, other releases or other vendors' repositories."""
    if not codename:
        return False
    origin = fields.get("o", "")
    key, suites = own_release_suites(distro, codename)
    if distro == "ubuntu":
        if origin == "Ubuntu":
            return fields.get("a", "") in suites
        if origin in _UBUNTU_PRO:
            pockets = {f"{codename}-{kind}-{pocket}" for kind in _UBUNTU_PRO[origin]
                       for pocket in ("security", "updates")}
            return fields.get("a", "") in pockets
        return False
    return origin == "Debian" and fields.get(key, "") in suites


def describe_file(source: str, fields: dict[str, str]) -> str:
    """A package file for messages: "Debian bookworm-backports", or the file itself."""
    origin, suite = fields.get("o", ""), fields.get("n") or fields.get("a", "")
    if origin or suite:
        return " ".join(x for x in (origin, suite) if x)
    return source


def foreign_sources(sources: list[str], files: dict[str, dict[str, str]],
                    distro: str, codename: str) -> list[str]:
    """The package files among ``sources`` (those offering one version) that are not
    the host's own release, described for a message. A version offered by no package
    file at all (only installed, or unknown) counts as foreign too."""
    if not sources:
        return ["no repository"]
    return sorted({describe_file(s, files.get(s, {})) for s in sources
                   if not own_release(files.get(s, {}), distro, codename)})


@dataclass
class Simulation:
    upgrades: dict[str, tuple[str, str]] = field(default_factory=dict)  # name -> (old, new)
    new: dict[str, str] = field(default_factory=dict)  # newly installed name -> version
    removals: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    # apt kept these back (they need a removal or a held package) or deferred them
    # (Ubuntu's phased updates)
    kept_back: list[str] = field(default_factory=list)


_KEPT_BACK = ("The following packages have been kept back:",
              "The following upgrades have been deferred due to phasing:")


def parse_simulation(text: str, keep_arch: bool = False) -> Simulation:
    """``apt-get -s`` -> Simulation. Names are base names (apt prints the native
    architecture without a qualifier), or with ``keep_arch`` as apt printed them, so
    foreign architectures stay apart (``libc6:i386``)."""
    sim = Simulation()
    removed: list[str] = []
    kept: list[str] = []
    in_removed = in_kept = False
    for line in text.splitlines():
        # With --no-remove apt prints the packages it would remove in this block and fails
        # with an error instead of simulating "Remv" lines.
        if in_removed and line[:1].isspace():
            removed += [base_name(p.rstrip("*")) for p in line.split()]  # "*": purge
            continue
        if in_kept and line[:1].isspace():
            kept += [base_name(p) for p in line.split()]
            continue
        in_removed = line == "The following packages will be REMOVED:"
        in_kept = line in _KEPT_BACK
        if m := _INST.match(line):
            name, old, new = m.group(1), m.group(2), m.group(3)
            name = name if keep_arch else base_name(name)
            if old:
                sim.upgrades[name] = (old, new)
            else:
                sim.new[name] = new
        elif m := _REMV.match(line):
            removed.append(base_name(m.group(1)))
        elif line.startswith("E: "):
            sim.errors.append(line[3:].strip())
    sim.removals = list(dict.fromkeys(removed))
    sim.kept_back = list(dict.fromkeys(kept))
    return sim


def check_simulation(sim: Simulation, planned: dict[str, str], *,
                     allow_extra_upgrades: bool = False,
                     allow_new_packages: tuple[str, ...] | dict[str, str] = ()) -> list[str]:
    """Problems that must stop the patch. ``planned`` maps base package names
    to the exact target version. ``allow_new_packages`` names the packages that may be
    newly installed; as a dict ({name: version}) only in exactly that version."""
    problems = [f"apt error: {e}" for e in sim.errors]
    problems += [f"would remove {name}" for name in sim.removals]
    for name, version in planned.items():
        if name not in sim.upgrades:
            problems.append(f"{name} would not be upgraded")
        elif sim.upgrades[name][1] != version:
            problems.append(f"{name} would become {sim.upgrades[name][1]}, planned {version}")
    for name, version in sim.new.items():
        if name not in allow_new_packages:
            problems.append(f"would newly install {name} {version}")
        elif isinstance(allow_new_packages, dict) and allow_new_packages[name] != version:
            problems.append(f"would newly install {name} {version}, "
                            f"planned {allow_new_packages[name]}")
    if not allow_extra_upgrades:
        for name, (old, new) in sim.upgrades.items():
            if name not in planned:
                problems.append(f"would also upgrade {name} {old} -> {new} (not in the plan)")
    return problems


def allowed_extras(sim: Simulation, planned: dict[str, str]) -> list[str]:
    """``package=version`` for everything the simulation installs beyond the plan, sorted.
    Only called after check_simulation() accepted these."""
    extras = {name: new for name, (_, new) in sim.upgrades.items() if name not in planned}
    extras.update(sim.new)
    return [f"{name}={version}" for name, version in sorted(extras.items())]


def parse_needrestart(text: str) -> tuple[list[str], bool]:
    """``needrestart -b`` -> (services needing a restart, reboot needed)."""
    services, reboot = [], False
    for line in text.splitlines():
        key, _, value = line.partition(":")
        value = value.strip()
        if key == "NEEDRESTART-SVC" and value:
            services.append(value)
        elif key == "NEEDRESTART-KSTA" and value in ("2", "3"):
            reboot = True  # 2: ABI compatible upgrade pending, 3: version upgrade pending
    return services, reboot


_PENDING = "APTWARDEN-PENDING:"


def parse_pending_restarts(text: str) -> list[str]:
    """Helper ``needrestart restart`` -> services that still need a restart after
    needrestart ran: it deferred or refused them, or their restart failed."""
    names = (line[len(_PENDING):].strip() for line in text.splitlines()
             if line.startswith(_PENDING))
    return [n for n in names if n]
