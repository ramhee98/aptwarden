"""patch_scope release: where versions come from, and the release plan."""

from pathlib import Path

import pytest

from aptwarden.definitions import Definition
from aptwarden.models import Finding, FindingStatus, Severity
from aptwarden.patch import apt
from aptwarden.patch.planner import release_items

FIXTURES = Path(__file__).parent.parent / "fixtures"
TRIXIE = (FIXTURES / "apt-cache-policy-trixie.txt").read_text()
NOBLE = (FIXTURES / "apt-cache-policy-noble.txt").read_text()
NOBLE_PKGS = (FIXTURES / "apt-cache-policy-noble-pkgs.txt").read_text()

MAIN = "http://deb.debian.org/debian trixie/main amd64 Packages"
UPDATES = "http://deb.debian.org/debian trixie-updates/main amd64 Packages"
SECURITY = "http://security.debian.org trixie-security/main amd64 Packages"
BACKPORTS = "http://deb.debian.org/debian trixie-backports/main amd64 Packages"
VENDOR = "https://download.example.com/linux/debian trixie/stable amd64 Packages"


def debian(n, a="stable", o="Debian"):
    return {"o": o, "a": a, "n": n, "l": o, "c": "main", "b": "amd64"}


FILES = {
    MAIN: debian("trixie"),
    UPDATES: debian("trixie-updates", "stable-updates"),
    SECURITY: debian("trixie-security", "stable-security"),
    BACKPORTS: debian("trixie-backports", "stable-backports", "Debian Backports"),
    VENDOR: {"o": "Example", "a": "trixie", "n": "trixie", "c": "stable"},
}


def test_parse_package_files_trixie():
    files = apt.parse_package_files(TRIXIE)
    assert files[SECURITY]["n"] == "trixie-security"
    assert files[MAIN] == {"v": "13.7", "o": "Debian", "a": "stable", "n": "trixie",
                           "l": "Debian", "c": "main", "b": "amd64"}
    assert files[UPDATES]["a"] == "stable-updates"
    assert all(apt.own_release(f, "debian", "trixie") for name, f in files.items()
               if name != apt.DPKG_STATUS)
    assert not apt.own_release(files[apt.DPKG_STATUS], "debian", "trixie")


def test_parse_package_files_noble():
    files = apt.parse_package_files(NOBLE)
    pockets = {f["a"] for name, f in files.items() if name != apt.DPKG_STATUS}
    assert pockets == {"noble", "noble-updates", "noble-security"}
    # Ubuntu says n=noble in every pocket: the suite decides
    assert {f["n"] for name, f in files.items() if name != apt.DPKG_STATUS} == {"noble"}
    assert all(apt.own_release(f, "ubuntu", "noble") for name, f in files.items()
               if name != apt.DPKG_STATUS)
    assert not any(apt.own_release(f, "ubuntu", "jammy") for f in files.values())


def test_parse_package_files_odd_lines():
    text = ("Package files:\n"
            " 500 http://example.org ./ Packages\n"  # flat repository, no Release file
            " 500 http://example.org/x a/b amd64 Packages\n"
            "     release o=Some, Inc.,a=x,n=x\n"
            "Pinned packages:\n"
            "     curl -> 8.1-2 with priority 990\n")
    files = apt.parse_package_files(text)
    assert files == {"http://example.org ./ Packages": {},
                     "http://example.org/x a/b amd64 Packages":
                         {"o": "Some, Inc.", "a": "x", "n": "x"}}


def test_parse_version_table_noble():
    table = apt.parse_version_table(NOBLE_PKGS)
    noble = "http://archive.ubuntu.com/ubuntu noble"
    assert table["libc6"] == {
        "2.39-0ubuntu8.12": [f"{noble}-updates/main amd64 Packages",
                             f"{noble}-security/main amd64 Packages"],
        "2.39-0ubuntu8.1": [],  # only installed
        "2.39-0ubuntu8": [f"{noble}/main amd64 Packages"],
    }
    assert table["base-files"]["13ubuntu10.5"] == [f"{noble}-updates/main amd64 Packages"]


@pytest.mark.parametrize("fields, distro, codename, own", [
    (debian("trixie"), "debian", "trixie", True),
    (debian("trixie-updates", "stable-updates"), "debian", "trixie", True),
    (debian("trixie-security", "stable-security"), "debian", "trixie", True),
    (debian("trixie-proposed-updates", "proposed-updates"), "debian", "trixie", False),
    (debian("trixie-backports", "stable-backports", "Debian Backports"), "debian", "trixie",
     False),
    (debian("forky", "testing"), "debian", "trixie", False),
    (debian("bookworm", "oldstable"), "debian", "trixie", False),
    # a=stable is only an alias: trixie's Release file still says n=trixie after forky
    (debian("trixie", "oldstable"), "debian", "trixie", True),
    ({"o": "Example", "a": "trixie", "n": "trixie"}, "debian", "trixie", False),
    ({"o": "Proxmox", "a": "stable", "n": "trixie"}, "debian", "trixie", False),
    ({}, "debian", "trixie", False),
    (debian("trixie"), "debian", "", False),
    ({"o": "Ubuntu", "a": "noble-updates", "n": "noble"}, "ubuntu", "noble", True),
    ({"o": "Ubuntu", "a": "noble-proposed", "n": "noble"}, "ubuntu", "noble", False),
    ({"o": "Ubuntu", "a": "noble-backports", "n": "noble"}, "ubuntu", "noble", False),
    ({"o": "UbuntuESMApps", "a": "noble-apps-security", "n": "noble"}, "ubuntu", "noble",
     True),
    ({"o": "UbuntuESM", "a": "noble-infra-updates", "n": "noble"}, "ubuntu", "noble", True),
    ({"o": "UbuntuESM", "a": "noble-apps-security", "n": "noble"}, "ubuntu", "noble", False),
    ({"o": "LP-PPA-example", "a": "noble", "n": "noble"}, "ubuntu", "noble", False),
    # Debian's own fields on an Ubuntu host do not count
    (debian("noble"), "ubuntu", "noble", False),
])
def test_own_release(fields, distro, codename, own):
    assert apt.own_release(fields, distro, codename) is own


def test_foreign_sources():
    assert apt.foreign_sources([MAIN, SECURITY], FILES, "debian", "trixie") == []
    assert apt.foreign_sources([BACKPORTS], FILES, "debian", "trixie") == \
        ["Debian Backports trixie-backports"]
    # offered by Debian and by another vendor in the same version: apt may take either
    assert apt.foreign_sources([MAIN, VENDOR], FILES, "debian", "trixie") == ["Example trixie"]
    assert apt.foreign_sources([], FILES, "debian", "trixie") == ["no repository"]
    assert apt.foreign_sources(["http://x ./ Packages"], FILES, "debian", "trixie") == \
        ["http://x ./ Packages"]


def test_parse_simulation_kept_back_and_phased():
    sim = apt.parse_simulation(
        "The following packages have been kept back:\n"
        "  linux-image-amd64 docker-ce\n"
        "The following upgrades have been deferred due to phasing:\n"
        "  libc6:amd64\n"
        "The following packages will be upgraded:\n"
        "  apt\n"
        "Inst apt [3.0.3] (3.0.4 Debian-Security:13/stable-security [amd64])\n")
    assert sim.kept_back == ["linux-image-amd64", "docker-ce", "libc6"]
    assert sim.upgrades == {"apt": ("3.0.3", "3.0.4")}


def test_check_simulation_checks_versions_of_new_packages():
    sim = apt.Simulation(upgrades={"a": ("1", "2")}, new={"linux-image-6.12.9-amd64": "6.12.9-1"})
    assert apt.check_simulation(sim, {"a": "2"},
                                allow_new_packages={"linux-image-6.12.9-amd64": "6.12.9-1"}) == []
    assert apt.check_simulation(sim, {"a": "2"},
                                allow_new_packages={"linux-image-6.12.9-amd64": "6.12.8-1"}) == \
        ["would newly install linux-image-6.12.9-amd64 6.12.9-1, planned 6.12.8-1"]
    assert apt.check_simulation(sim, {"a": "2"}, allow_new_packages={}) == \
        ["would newly install linux-image-6.12.9-amd64 6.12.9-1"]


# --- release_items ---------------------------------------------------------------------

INSTALLED = {"libc6:amd64": ("glibc", "2.41-12"), "libc-bin": ("glibc", "2.41-12"),
             "tzdata": ("tzdata", "2026c-0+deb13u1"),
             "linux-image-amd64": ("linux-signed-amd64", "6.12.8+1"),
             "curl": ("curl", "8.14.1-2"), "libcurl4t64:amd64": ("curl", "8.14.1-2")}


def plan(upgrades, new=None, origins=None, findings=(), definitions=(), sources=None):
    sim = apt.Simulation(upgrades=upgrades, new=new or {})
    table = {}
    for name, (_, version) in {**upgrades, **{n: (None, v) for n, v in (new or {}).items()}
                               }.items():
        table[name] = {version: (origins or {}).get(name, [MAIN])}
    if sources is None:
        sources = {}
        for name, (_, version) in upgrades.items():
            src, _ = INSTALLED.get(name, INSTALLED.get(f"{name}:amd64"))
            sources[(name, version)] = (src, version)
        for name, version in (new or {}).items():
            sources[(name, version)] = ("linux-signed-amd64", "6.12.9+1")
    return release_items(sim, table, FILES, sources, INSTALLED, list(findings),
                         list(definitions), "trixie", distro="debian")


GLIBC = {"libc6": ("2.41-12", "2.41-12+deb13u4"), "libc-bin": ("2.41-12", "2.41-12+deb13u4")}


def test_release_items_group_by_source():
    items = plan({**GLIBC, "tzdata": ("2026c-0+deb13u1", "2026f-0+deb13u1")})
    assert [(i.source_package, i.installed_version, i.target_source_version, i.skipped)
            for i in items] == [("glibc", "2.41-12", "2.41-12+deb13u4", None),
                                ("tzdata", "2026c-0+deb13u1", "2026f-0+deb13u1", None)]
    assert items[0].targets == {"libc-bin": "2.41-12+deb13u4", "libc6": "2.41-12+deb13u4"}
    assert items[0].vulns == [] and items[0].fixed_version is None
    assert items[0].to_dict()["fixed"] is None


def test_release_items_carry_the_vulnerabilities_they_fix():
    f = Finding("CVE-2026-9", "glibc", "2.41-12", FindingStatus.FIXABLE,
                fixed_version="2.41-12+deb13u3", severity=Severity.HIGH)
    item, = plan(GLIBC, findings=[f])
    assert item.vulns == ["CVE-2026-9"] and item.severity == Severity.HIGH
    assert item.fixed_version == "2.41-12+deb13u3" and not item.skipped


def test_release_items_hold_back_the_whole_source_from_a_foreign_repository():
    items = plan(GLIBC, origins={"libc-bin": [BACKPORTS]})
    item, = items
    assert item.skipped == ("libc-bin 2.41-12+deb13u4 comes from Debian Backports "
                            "trixie-backports, not only from trixie's own repositories")
    assert item.targets == {}  # libc6 is held back with it
    # the same version from Debian and from another vendor: not taken either
    item, = plan(GLIBC, origins={"libc6": [MAIN, VENDOR]})
    assert "Example trixie" in item.skipped
    # a version that no repository offers
    item, = plan(GLIBC, origins={"libc6": []})
    assert "no repository" in item.skipped


def test_release_items_hold_back_blocked_and_restricted_sources():
    block = Definition.from_dict({
        "schema_version": 1, "id": "AW-2026-0009", "summary": "bad curl", "severity": "high",
        "package": "curl", "action": "block", "published": "2026-10-22",
        "affected": [{"release": "trixie", "ranges": [{"introduced": "8.14.1-2+deb13u1",
                                                      "fixed": "8.14.1-2+deb13u2"}]}]})
    curl = {"curl": ("8.14.1-2", "8.14.1-2+deb13u1"),
            "libcurl4t64": ("8.14.1-2", "8.14.1-2+deb13u1")}
    item, = plan(curl, definitions=[block])
    assert item.skipped == "candidate 8.14.1-2+deb13u1 is blocked by AW-2026-0009"
    restricted = Finding("CVE-2026-7", "curl", "8.14.1-2", FindingStatus.FIXABLE,
                         fixed_version="8.14.1-2+deb13u1", action="report")
    item, = plan(curl, findings=[restricted])
    assert item.skipped == "a definition restricts CVE-2026-7 to reporting"


def test_release_items_refuse_odd_answers():
    item, = plan({"tzdata": ("2026f-0+deb13u1", "2026c-0+deb13u1")})
    assert item.skipped == "tzdata 2026f-0+deb13u1 -> 2026c-0+deb13u1 is not an upgrade"
    item, = plan({"tzdata": ("2026c-0+deb13u1", "2026f-0+deb13u1")}, sources={})
    assert item.skipped == "no package data for tzdata 2026f-0+deb13u1"
    item, = plan(GLIBC, sources={("libc6", "2.41-12+deb13u4"): ("glibc", "2.41-12+deb13u4"),
                                 ("libc-bin", "2.41-12+deb13u4"): ("glibc", "2.41-12+deb13u3")})
    assert item.skipped.startswith("candidates come from different source versions")


def test_release_items_new_kernel_package():
    items = plan({"linux-image-amd64": ("6.12.8+1", "6.12.9+1")},
                 new={"linux-image-6.12.9-amd64": "6.12.9-1"},
                 sources={("linux-image-amd64", "6.12.9+1"): ("linux-signed-amd64", "6.12.9+1"),
                          ("linux-image-6.12.9-amd64", "6.12.9-1"):
                              ("linux-signed-amd64", "6.12.9+1")})
    item, = items
    assert not item.skipped
    assert item.targets == {"linux-image-amd64": "6.12.9+1",
                            "linux-image-6.12.9-amd64": "6.12.9-1"}


def test_parse_simulation_keeps_foreign_architectures_apart():
    text = ("Inst libc6 [2.41-12] (2.41-12+deb13u4 Debian:13.8/stable [amd64])\n"
            "Inst libc6:i386 [2.41-12] (2.41-12+deb13u4 Debian:13.8/stable [i386])\n")
    assert apt.parse_simulation(text, keep_arch=True).upgrades == {
        "libc6": ("2.41-12", "2.41-12+deb13u4"), "libc6:i386": ("2.41-12", "2.41-12+deb13u4")}
    assert list(apt.parse_simulation(text).upgrades) == ["libc6"]


def test_release_items_foreign_architecture_joins_its_source():
    upgrades = {"libc6": ("2.41-12", "2.41-12+deb13u4"),
                "libc6:i386": ("2.41-12", "2.41-12+deb13u4")}
    item, = plan(upgrades, sources={("libc6", "2.41-12+deb13u4"): ("glibc", "2.41-12+deb13u4")})
    assert not item.skipped
    assert item.targets == {"libc6": "2.41-12+deb13u4", "libc6:i386": "2.41-12+deb13u4"}
