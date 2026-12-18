import pytest

from aptwarden.inventory import (
    APT_TARGETS_FORMAT,
    InventoryError,
    collect,
    detect_distro,
    parse_apt_suites,
    parse_distro_info,
    parse_dpkg_query,
    parse_facts,
    parse_os_release,
    support_note,
)
from aptwarden.models import HostInventory
from aptwarden.transport import TransportError
from tests.conftest import (
    UBUNTU_CSV,
    FakeTransport,
    debian_host_commands,
    fixture_text,
    ubuntu_host_commands,
)


def test_parse_real_dpkg_output():
    packages = parse_dpkg_query(fixture_text("dpkg-query-trixie.txt"))
    # 250 lines, one of them "ic " (config files only) is skipped
    assert len(packages) == 249
    by_name = {p.name: p for p in packages}
    # binary version with epoch, source version without
    bsdutils = by_name["bsdutils"]
    assert (bsdutils.version, bsdutils.source, bsdutils.source_version) == (
        "1:2.41-5", "util-linux", "2.41-5")
    # binNMU: binary +b5, source without
    bash = by_name["bash"]
    assert (bash.version, bash.source_version) == ("5.2.37-2+b5", "5.2.37-2")
    # multi-arch qualifier kept on the binary name
    assert "bind9-libs:amd64" in by_name


@pytest.mark.parametrize("line", [
    "evil\x1b[2J\t1\tevil\t1\tii \tamd64",       # control characters in the name
    "openssl\t3.5\x1b]0;x\x07\topenssl\t3.5\tii \tamd64",  # ... in the version
    "openssl\t3.5\topen ssl\t3.5\tii \tamd64",      # in the source
    "openssl\t3.5\topenssl\t3.5\n1\tii \tamd64",   # a line break in a field
    "openssl\t3.5\topenssl\t3.5\tii \tamd\x9b64",   # C1 in the architecture
    "-oops\t1\t\t\tii \tamd64",
    "openssl\t\topenssl\t3.5\tii \tamd64",          # empty version
])
def test_parse_dpkg_rejects_invalid_package_data(line):
    with pytest.raises(InventoryError, match="invalid package data|unexpected dpkg-query") as e:
        parse_dpkg_query(line + "\n")
    assert "\x1b" not in str(e.value) and "\x9b" not in str(e.value)


def test_parse_dpkg_accepts_deprecated_underscore():
    # dpkg still accepts "_" in package names, e.g. in old third-party packages
    [pkg] = parse_dpkg_query("vendor_tool\t1.0-1\tvendor_tool\t\tii \tamd64\n")
    assert (pkg.name, pkg.source) == ("vendor_tool", "vendor_tool")


def test_parse_dpkg_status_filter():
    text = (
        "a\t1\ta\t1\tii \tamd64\n"
        "b\t1\tb\t1\trc \tamd64\n"
        "c\t1\tc\t1\thi \tamd64\n"
        "d\t1\td\t1\tiF \tamd64\n"
        "e\t1\te\t1\tpn \tamd64\n"
    )
    assert [p.name for p in parse_dpkg_query(text)] == ["a", "c", "d"]


def test_parse_dpkg_fills_missing_source():
    p = parse_dpkg_query("foo:amd64\t1.0-1\t\t\tii \tamd64\n")[0]
    assert (p.source, p.source_version) == ("foo", "1.0-1")


def test_parse_dpkg_rejects_garbage():
    with pytest.raises(InventoryError):
        parse_dpkg_query("not tab separated\n")


def test_parse_os_release():
    osr = parse_os_release(fixture_text("os-release-trixie.txt"))
    assert osr["ID"] == "debian"
    assert osr["VERSION_CODENAME"] == "trixie"
    assert osr["VERSION_ID"] == "13"
    assert osr["PRETTY_NAME"] == "Debian GNU/Linux 13 (trixie)"


def test_parse_facts():
    assert parse_facts("a=1\nnoise\nb = two words\n") == {"a": "1", "b": "two words"}


def test_collect():
    t = FakeTransport("web01", debian_host_commands())
    inv = collect(t)
    assert inv.host == "web01"
    assert (inv.os_id, inv.os_version_id, inv.codename) == ("debian", "13", "trixie")
    assert inv.debian_version == "13.1"
    assert (inv.distro, inv.os_version) == ("debian", "13.1")
    assert inv.release_label() == "Debian 13.1 (trixie)"
    assert len(inv.packages) == 249
    assert inv.facts["virt"] == "lxc"
    assert inv.facts["needrestart_installed"] == "no"
    sources = inv.source_packages()
    assert sorted(sources[("util-linux", "2.41-5")])[:2] == ["bsdextrautils", "bsdutils"]


def test_collect_rejects_non_debian():
    cmds = debian_host_commands(os_release='ID=fedora\nVERSION_ID="40"\n')
    with pytest.raises(InventoryError, match="not a Debian"):
        collect(FakeTransport("x", cmds))


def test_collect_accepts_debian_derivatives_but_needs_codename():
    cmds = debian_host_commands(os_release='ID=foo\nID_LIKE="debian"\nVERSION_ID=1\n')
    with pytest.raises(InventoryError, match="VERSION_CODENAME"):
        collect(FakeTransport("x", cmds))


def test_collect_wraps_transport_errors():
    class Broken(FakeTransport):
        def run(self, argv, timeout=None):
            raise TransportError("ssh 192.0.2.1: Connection refused")

    with pytest.raises(InventoryError, match="Connection refused"):
        collect(Broken("x", {}))


def test_parse_apt_suites():
    text = (
        # Release file read: the codename wins over the sources entry's "stable-security"
        "deb|Packages|trixie-security|stable-security\n"
        "deb|Translations|trixie-security|stable-security\n"
        # before the first apt update there is no codename, only the sources entry
        "deb|Packages||trixie\n"
        "deb|Packages|trixie-updates|trixie-updates\n"
        "deb-src|Sources|forky|forky\n"       # source packages are not installed from
        "deb|Packages||./\n"                  # flat repository
        "deb|Packages|bad\x1b[2J|bad\n"       # garbage from the host
        "noise\n"
    )
    assert parse_apt_suites(text) == ["trixie", "trixie-security", "trixie-updates"]


def test_collect_apt_suites():
    inv = collect(FakeTransport("web01", debian_host_commands(apt_suites=("trixie",))))
    assert inv.facts["apt_suites"] == "trixie"
    assert inv.apt_suites() == {"trixie"}


def test_collect_without_apt_suites():
    cmds = debian_host_commands()
    del cmds[("apt-get", "indextargets", f"--format={APT_TARGETS_FORMAT}")]
    inv = collect(FakeTransport("web01", cmds))  # e.g. apt too old for indextargets
    assert "apt_suites" not in inv.facts
    assert inv.apt_suites() is None


@pytest.mark.parametrize("release, version, suites", [
    ("noble", "24.04 LTS", {"noble", "noble-updates", "noble-security"}),
    # 26.04 has no "LTS" in VERSION, only in PRETTY_NAME
    ("resolute", "26.04 LTS", {"resolute", "resolute-updates", "resolute-security"}),
])
def test_collect_ubuntu(release, version, suites):
    inv = collect(FakeTransport("u1", ubuntu_host_commands(release, sorted(suites))))
    assert (inv.distro, inv.os_id, inv.codename) == ("ubuntu", "ubuntu", release)
    assert inv.os_version == version
    assert inv.debian_version == "trixie/sid"  # the Debian base, not shown
    assert inv.release_label() == f"Ubuntu {version} ({release})"
    assert inv.apt_suites() == suites
    assert inv.summary()["distro"] == "ubuntu"
    assert inv.facts["support_end"] > "2029" and inv.facts["esm_end"] > "2034"


def test_parse_apt_suites_ubuntu():
    # Ubuntu's Release files say "Codename: noble" for every pocket; with the Debian
    # rule all pockets would collapse into "noble" and -security would look missing
    text = ("deb|Packages|noble|noble-security\n"
            "deb|Packages|noble|noble-updates\n"
            "deb|Packages|noble|noble\n"
            "deb|Packages||noble-apps-security\n"   # Ubuntu Pro, before apt update
            "deb|Packages|noble|bad\x1b[2J\n")
    assert parse_apt_suites(text, "ubuntu") == [
        "noble", "noble-apps-security", "noble-security", "noble-updates"]
    assert parse_apt_suites(text) == ["noble", "noble-apps-security"]


@pytest.mark.parametrize("os_release, expected", [
    ({"ID": "debian"}, "debian"),
    ({"ID": "ubuntu", "ID_LIKE": "debian"}, "ubuntu"),
    ({"ID": "raspbian", "ID_LIKE": "debian"}, "debian"),
    ({"ID": "linuxmint", "ID_LIKE": "ubuntu debian"}, "unsupported distribution"),
    ({"ID": "pop", "ID_LIKE": "ubuntu debian"}, "unsupported distribution"),
    ({"ID": "fedora"}, "not a Debian based system"),
    ({"ID": "foo", "ID_LIKE": "notdebian"}, "not a Debian based system"),
])
def test_detect_distro(os_release, expected):
    if expected in ("debian", "ubuntu"):
        assert detect_distro(os_release) == expected
    else:
        with pytest.raises(InventoryError, match=expected):
            detect_distro(os_release)


def test_parse_distro_info():
    assert parse_distro_info(UBUNTU_CSV, "focal") == {"support_end": "2025-05-29",
                                                      "esm_end": "2030-04-23"}
    assert parse_distro_info(UBUNTU_CSV, "questing") == {"support_end": "2026-07-09"}
    old = "Version,codename,series,created,release,eol,eol-server,eol-esm\n" \
          "24.04 LTS,Noble Numbat,noble,2023-10-12,2024-04-25,2029-05-31,2029-05-31,2034-04-25\n"
    assert parse_distro_info(old, "noble")["esm_end"] == "2034-04-25"
    assert parse_distro_info(old, "resolute") == {}  # older file: release unknown
    assert parse_distro_info("series,eol\nnoble,soon\x1b[2J\n", "noble") == {}


@pytest.mark.parametrize("codename, today, expected", [
    ("noble", "2026-11-23", None),
    ("focal", "2025-05-29", None),  # the last day of support
    ("focal", "2026-11-23", "Ubuntu 20.04 LTS (focal) is out of standard support since "
                            "2025-05-29: security fixes only through Ubuntu Pro (ESM until "
                            "2030-04-23)"),
    ("focal", "2031-01-01", "Ubuntu 20.04 LTS (focal) is out of support since 2030-04-23: "
                            "no security fixes"),
    ("questing", "2026-11-23", "Ubuntu 25.10 (questing) is out of support since 2026-07-09: "
                               "no security fixes"),
    ("unknown", "2040-01-01", None),
])
def test_support_note(codename, today, expected):
    from datetime import date

    version = {"focal": "20.04 LTS", "noble": "24.04 LTS", "questing": "25.10"}.get(codename, "?")
    inv = HostInventory("h", "ubuntu", "", codename, "", "amd64", [],
                        facts=parse_distro_info(UBUNTU_CSV, codename), distro="ubuntu",
                        os_version=version)
    assert support_note(inv, date.fromisoformat(today)) == expected


def test_collect_unreadable_sources():
    from aptwarden.inventory import unreadable_sources
    from aptwarden.runner import host_notes

    warning = "W: Unable to read /etc/apt/sources.list - open (13: Permission denied)\n"
    assert unreadable_sources(warning) == ["/etc/apt/sources.list"]
    assert unreadable_sources("W: Unable to read \x1b[31m - open\n") == []
    cmds = debian_host_commands(apt_suites=())
    cmds[("apt-get", "indextargets", f"--format={APT_TARGETS_FORMAT}")] = (0, "", warning)
    inv = collect(FakeTransport("web01", cmds))
    assert inv.facts["apt_sources_unreadable"] == "/etc/apt/sources.list"
    note, = [n for n in host_notes(inv) if "apt cannot read" in n]
    assert note.startswith("apt cannot read /etc/apt/sources.list without root, so aptwarden "
                           "sees none of its repositories")


def test_collect_reboot_required_packages():
    from aptwarden.runner import host_notes

    cmds = debian_host_commands()
    cmds[("sh", "*")] = (0, "kernel=6.12.57+deb13-amd64\nreboot_required=yes\n"
                            "reboot_required_pkgs=libc6 linux-image-6.12.57+deb13-amd64 "
                            "libc6 \x1b[31mevil libssl3t64:amd64 \n", "")
    inv = collect(FakeTransport("web01", cmds))
    # names only, sorted and once: control characters and arch qualifiers are dropped
    assert inv.facts["reboot_required_pkgs"] == "libc6 linux-image-6.12.57+deb13-amd64"
    assert "reboot required by libc6, linux-image-6.12.57+deb13-amd64" in host_notes(inv)
    cmds[("sh", "*")] = (0, "reboot_required=yes\n", "")  # no .pkgs file
    inv = collect(FakeTransport("web01", cmds))
    assert "reboot_required_pkgs" not in inv.facts
    assert "reboot required" in host_notes(inv)


def test_facts_script_reads_the_reboot_packages(tmp_path):
    import subprocess

    from aptwarden.inventory import FACTS_SCRIPT

    (tmp_path / "reboot-required").touch()
    (tmp_path / "reboot-required.pkgs").write_text("linux-image-amd64\nlibc6\nlibc6\n")
    script = FACTS_SCRIPT.replace("/run/", f"{tmp_path}/")
    facts = parse_facts(subprocess.run(["sh", "-c", script], capture_output=True, text=True,
                                       check=True).stdout)
    assert facts["reboot_required"] == "yes"
    assert facts["reboot_required_pkgs"] == "libc6 linux-image-amd64"
