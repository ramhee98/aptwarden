"""Checks on the shipped systemd units."""

from __future__ import annotations

from pathlib import Path

import pytest

UNITS = Path(__file__).resolve().parents[2] / "contrib" / "systemd"


def _setting(unit: Path, key: str) -> list[str]:
    return _setting_text(unit.read_text(), key)


def _setting_text(text: str, key: str) -> list[str]:
    return [line.split("=", 1)[1].strip() for line in text.splitlines()
            if line.startswith(f"{key}=")]


def test_runtime_directories_are_not_shared():
    # systemd removes a unit's RuntimeDirectory when that unit stops, even if another
    # running unit names the same directory: a patch run that ended during the report
    # deleted the report's SSH control socket directory.
    owners: dict[str, str] = {}
    for unit in sorted(UNITS.glob("*.service")):
        for d in _setting(unit, "RuntimeDirectory"):
            for name in d.split():
                assert name not in owners, f"{unit.name} and {owners[name]} share {name}"
                owners[name] = unit.name
    assert {"aptwarden-report.service", "aptwarden-patch.service"} <= set(owners.values())


def _publish_script(www: Path, rsync: Path) -> str:
    """The publish unit's shell script as systemd runs it, on ``www`` with ``rsync``."""
    import shlex

    text = (UNITS / "aptwarden-status-publish.service").read_text().replace("\\\n", " ")
    [command] = _setting_text(text, "ExecStart")
    sh, flag, script = shlex.split(command)
    assert (sh, flag) == ("/bin/sh", "-c")
    return (script.replace("$$", "$").replace("/var/lib/aptwarden/www", str(www))
            .replace("/usr/bin/rsync", str(rsync)))


@pytest.mark.parametrize(("rewrites", "fails", "copies", "rc"), [
    (0, False, 1, 0),  # nothing changed meanwhile: one copy
    (1, False, 2, 0),  # a run rewrote the page during the copy: copied again
    (99, False, 5, 1),  # it never settles: gives up and fails
    (0, True, 1, 1),  # rsync failed
])
def test_publish_copies_again_when_the_page_changed(tmp_path, rewrites, fails, copies, rc):
    import subprocess

    www = tmp_path / "www"
    www.mkdir()
    (www / "status.json").write_text("{}")
    (www / "index.html").write_text("page 0")
    log = tmp_path / "rsync.log"
    rsync = tmp_path / "rsync"
    # each call logs its arguments; the first `rewrites` calls replace the page meanwhile
    rsync.write_text(f"""#!/bin/sh
echo "$*" >> {log}
n=$(wc -l < {log})
[ "$n" -le {rewrites} ] && echo "page $n" > index.html.new && mv index.html.new index.html
exit {1 if fails else 0}
""")
    rsync.chmod(0o755)
    env = {"PUBLISH_TARGET": "pub@web.example", "PATH": "/usr/bin:/bin"}
    result = subprocess.run(["sh", "-c", _publish_script(www, rsync)], capture_output=True,
                            text=True, env=env)
    calls = log.read_text().splitlines()
    assert len(calls) == copies and result.returncode == rc, result.stderr
    assert calls[0].endswith("status.json index.html pub@web.example:")
    assert ("kept changing" in result.stderr) == (rewrites == 99)
