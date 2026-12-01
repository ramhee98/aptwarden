"""Decide what to patch on a host.

1. select findings: fixable, allowed by the host policy (severity or KEV), not
   restricted by a custom definition (action "report")
2. group them by installed source package; every installed binary of that
   source is upgraded together, so the set stays consistent
3. take the host's apt candidates and resolve their *source* versions (binary
   and source versions can differ by epoch or binNMU); a candidate must reach
   the fixed version and must not be blocked by a definition
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from aptwarden import debversion
from aptwarden.definitions import Definition
from aptwarden.models import Finding, FindingStatus, Severity
from aptwarden.patch import apt
from aptwarden.patch.apt import base_name


@dataclass
class PlanItem:
    source_package: str
    installed_version: str
    # highest fixed version among the selected findings; None for a release update
    # that fixes no known vulnerability
    fixed_version: str | None
    severity: Severity
    vulns: list[str]
    binaries: list[str]  # installed names, e.g. libssl3t64:amd64
    targets: dict[str, str] = field(default_factory=dict)  # binary -> candidate version
    target_source_version: str | None = None
    skipped: str | None = None
    # the fixed version is only in these repositories, which the host's sources lack
    missing_source: str | None = None

    def to_dict(self) -> dict:
        return {"source_package": self.source_package, "installed": self.installed_version,
                "fixed": self.fixed_version, "severity": str(self.severity),
                "vulns": self.vulns, "binaries": self.binaries, "targets": self.targets,
                "target_source_version": self.target_source_version, "skipped": self.skipped}


def select(findings: list[Finding], policy: dict) -> list[Finding]:
    allowed = {Severity.parse(s) for s in policy["auto_patch_severities"]}
    return [
        f for f in findings
        if f.status == FindingStatus.FIXABLE and f.fixed_version
        and f.action != "report"  # a definition restricted this vulnerability to reporting
        and (f.severity in allowed or (policy["auto_patch_kev"] and f.kev))
    ]


def group(findings: list[Finding]) -> list[PlanItem]:
    items: dict[tuple[str, str], PlanItem] = {}
    for f in findings:
        key = (f.source_package, f.installed_version)
        item = items.get(key)
        if item is None:
            item = items[key] = PlanItem(f.source_package, f.installed_version,
                                         f.fixed_version, f.severity, [], [])
        item.vulns.append(f.vuln_id)
        item.missing_source = item.missing_source or f.missing_source
        item.binaries = sorted(set(item.binaries) | set(f.binaries))
        item.severity = max(item.severity, f.severity)
        if debversion.compare(f.fixed_version, item.fixed_version) > 0:
            item.fixed_version = f.fixed_version
    return sorted(items.values(), key=lambda i: (-i.severity, i.source_package))


def preview(findings: list[Finding], policy: dict, definitions: list[Definition],
            release: str, *, distro: str) -> list[PlanItem]:
    """What a patch run would select from stored findings, without asking the
    host: no apt candidates, so an item is only marked skipped when its fixed
    version itself is blocked by a definition or lies in a repository the host's
    sources lack (the run checks the candidate)."""
    selected = select(findings, policy)
    items = group(selected)
    missing = {(f.source_package, f.installed_version): f.missing_source
               for f in selected if f.missing_source}
    for item in items:
        repos = missing.get((item.source_package, item.installed_version))
        if repos:
            item.skipped = f"fixed version {item.fixed_version} is only in {repos}, " \
                           "which the host's apt sources lack"
            continue
        block = blocked_by(definitions, item.source_package, release, item.fixed_version,
                           distro=distro)
        if block:
            item.skipped = f"fixed version {item.fixed_version} is blocked by {block.id}"
    return items


def parse_show(text: str) -> dict[tuple[str, str], tuple[str, str]]:
    """``apt-cache show pkg=ver...`` -> {(package, version): (source, source_version)}."""
    result = {}
    for stanza in re.split(r"\n\s*\n", text):
        fields = {}
        for line in stanza.splitlines():
            key, sep, value = line.partition(":")
            if sep and not line[0].isspace():
                fields[key] = value.strip()
        if "Package" not in fields or "Version" not in fields:
            continue
        source, source_version = fields["Package"], fields["Version"]
        if "Source" in fields:
            m = re.match(r"^(\S+)(?:\s+\((\S+)\))?$", fields["Source"])
            if m:
                source = m.group(1)
                source_version = m.group(2) or fields["Version"]
        result[(fields["Package"], fields["Version"])] = (source, source_version)
    return result


def blocked_by(definitions: list[Definition], source: str, release: str,
               version: str, *, distro: str) -> Definition | None:
    for d in definitions:
        if d.action != "block" or d.package != source or d.expired():
            continue
        verdict = d.evaluate(release, version, distro=distro)
        if verdict and verdict[0]:
            return d
    return None


def resolve(item: PlanItem, candidates: dict[str, str | None],
            installed: dict[str, str], sources: dict[tuple[str, str], tuple[str, str]],
            definitions: list[Definition], release: str, *, distro: str) -> None:
    """Fill targets or mark the item as skipped. ``candidates`` and
    ``installed`` are keyed by the installed binary name."""
    targets = {}
    for binary in item.binaries:
        cand = candidates.get(binary) or candidates.get(base_name(binary))
        if cand and cand != installed.get(binary):
            targets[binary] = cand
    if not targets and item.missing_source:
        item.skipped = (f"fixed version {item.fixed_version} is only in {item.missing_source}, "
                        "which the host's apt sources lack")
        return
    if not targets:
        cands = sorted({c for b in item.binaries
                        if (c := candidates.get(b) or candidates.get(base_name(b)))})
        item.skipped = (f"installed {item.installed_version}, fix needs {item.fixed_version}, "
                        f"but the host's apt sources offer nothing newer"
                        + (f" (candidate {', '.join(cands)})" if cands else "")
                        + ": mirror behind, *-security missing, or fix only in a point "
                          "release")
        return
    source_versions = set()
    for binary, cand in targets.items():
        src = sources.get((base_name(binary), cand))
        if src is None or src[0] != item.source_package:
            item.skipped = (f"candidate {binary} {cand} does not belong to source "
                            f"{item.source_package}")
            return
        source_versions.add(src[1])
    if len(source_versions) != 1:
        item.skipped = f"candidates come from different source versions: {sorted(source_versions)}"
        return
    target = source_versions.pop()
    item.target_source_version = target
    if debversion.compare(target, item.fixed_version) < 0:
        item.skipped = (f"candidate {target} does not reach the fixed version "
                        f"{item.fixed_version} (security repository missing?)")
        return
    block = blocked_by(definitions, item.source_package, release, target, distro=distro)
    if block:
        item.skipped = f"candidate {target} is blocked by {block.id}"
        return
    item.targets = targets


# The helper refuses more arguments than this in one call (aptwarden-helper,
# check_packages).
HELPER_MAX_PACKAGES = 500


def release_items(upgrade: apt.Simulation, table: dict[str, dict[str, list[str]]],
                  files: dict[str, dict[str, str]],
                  sources: dict[tuple[str, str], tuple[str, str]],
                  installed: dict[str, tuple[str, str]], findings: list[Finding],
                  definitions: list[Definition], release: str, *,
                  distro: str) -> list[PlanItem]:
    """Plan items for every pending update of the host's own release (patch_scope
    release), from apt's own upgrade simulation (``upgrade``). Grouped by source
    package, like the vulnerability plan, so the binaries of one source move together.

    A group is held back as a whole (``skipped``) if one of its binaries
    - comes from a repository outside the host's own release (backports, other
      vendors, proposed updates), or is offered there too in the same version,
    - is not a real upgrade or has no package data,
    - is blocked by a definition, or belongs to a source package whose vulnerability
      a definition restricts to reporting.

    ``table`` is the version table of the binaries (``apt-cache policy``), ``files``
    the Release data of the package files, ``sources`` (package, version) -> (source,
    source version) from ``apt-cache show``, ``installed`` binary -> (source, source
    version) from the inventory. Newly installed binaries (``upgrade.new``) get
    ``"(new)"`` as their installed version in ``targets``' item."""
    by_binary = {base_name(name): v for name, v in installed.items()}
    wanted: dict[str, tuple[str | None, str]] = {
        name: (old, new) for name, (old, new) in upgrade.upgrades.items()}
    wanted.update({name: (None, new) for name, new in upgrade.new.items()})
    fixable: dict[str, list[Finding]] = {}
    restricted: dict[str, list[str]] = {}
    for f in findings:
        if f.status != FindingStatus.FIXABLE:
            continue
        fixable.setdefault(f.source_package, []).append(f)
        if f.action == "report":
            restricted.setdefault(f.source_package, []).append(f.vuln_id)

    groups: dict[str, PlanItem] = {}
    problems: dict[str, str] = {}
    versions: dict[str, set[str]] = {}
    for name, (old, new) in sorted(wanted.items()):
        base = base_name(name)
        src = sources.get((base, new))  # apt-cache show prints names without architecture
        source = src[0] if src else by_binary.get(base, (base, ""))[0]
        item = groups.get(source)
        if item is None:
            installed_src = next((v for b, (s_, v) in by_binary.items() if s_ == source),
                                 "(new)")
            item = groups[source] = PlanItem(source, installed_src, None, Severity.UNKNOWN,
                                             [], [])
        item.binaries.append(name)
        item.targets[name] = new
        if source in problems:
            continue
        foreign = apt.foreign_sources(table.get(name, {}).get(new, []), files, distro, release)
        if src is None:
            problems[source] = f"no package data for {name} {new}"
        elif foreign:
            problems[source] = (f"{name} {new} comes from {', '.join(foreign)}, not only from "
                                f"{release}'s own repositories")
        elif old is not None and debversion.compare(new, old) <= 0:
            problems[source] = f"{name} {old} -> {new} is not an upgrade"
        else:
            versions.setdefault(source, set()).add(src[1])

    items = []
    for source, item in groups.items():
        found = fixable.get(source, [])
        item.vulns = sorted({f.vuln_id for f in found})
        if found:
            item.severity = max(f.severity for f in found)
            fixed = [f.fixed_version for f in found if f.fixed_version]
            if fixed:
                item.fixed_version = max(fixed, key=debversion.sort_key)
        if source in problems:
            item.skipped = problems[source]
        elif len(versions.get(source, ())) != 1:
            item.skipped = (f"candidates come from different source versions: "
                            f"{sorted(versions.get(source, ()))}")
        else:
            item.target_source_version = next(iter(versions[source]))
            if block := blocked_by(definitions, source, release, item.target_source_version,
                                   distro=distro):
                item.skipped = f"candidate {item.target_source_version} is blocked by {block.id}"
            elif source in restricted:
                item.skipped = ("a definition restricts " + ", ".join(sorted(restricted[source]))
                                + " to reporting")
        if item.skipped:
            item.targets = {}
        items.append(item)
    return sorted(items, key=lambda i: (bool(i.skipped), -i.severity, i.source_package))

