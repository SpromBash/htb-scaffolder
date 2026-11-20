"""End-to-end CLI tests.

subprocess.Popen is faked: instead of running nmap it copies the realistic
fixture XML files to where nmap would write them. Everything else (scanner,
real parser, report, workspace) runs for real.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from htb_scaffolder import __version__, scanner
from htb_scaffolder.cli import app

FIXTURES = Path(__file__).parent / "fixtures"
IP = "10.129.0.10"

runner = CliRunner()


class FixtureNmap:
    """Fake Popen: writes fixture XML for each -oX path, by output basename."""

    calls: list[list[str]] = []
    xml_for: dict[str, str] = {}
    interrupt_on_call: int | None = None

    def __init__(self, cmd: list[str], **kwargs: Any) -> None:
        type(self).calls.append(cmd)
        self.cmd = cmd
        self.returncode = 0

    def communicate(self) -> tuple[None, str]:
        if type(self).interrupt_on_call == len(type(self).calls):
            raise KeyboardInterrupt
        xml = Path(self.cmd[self.cmd.index("-oX") + 1])
        txt = Path(self.cmd[self.cmd.index("-oN") + 1])
        shutil.copy(FIXTURES / type(self).xml_for[xml.name], xml)
        txt.write_text("# nmap normal output\n", encoding="utf-8")
        return None, ""

    def terminate(self) -> None:
        pass

    def wait(self, timeout: float | None = None) -> int:
        return 0

    def kill(self) -> None:  # pragma: no cover
        pass


@pytest.fixture()
def nmap_env(monkeypatch: pytest.MonkeyPatch) -> type[FixtureNmap]:
    """nmap 'installed', not root, VPN up, Popen faked with fixtures."""
    fake = type(
        "Fake",
        (FixtureNmap,),
        {"calls": [], "xml_for": {"allports.xml": "allports.xml", "initial.xml": "services.xml"}},
    )
    monkeypatch.setattr(subprocess, "Popen", fake)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/nmap")
    monkeypatch.setattr(scanner, "is_root", lambda: False)
    monkeypatch.setattr(scanner, "vpn_interfaces", lambda *a: ["tun0"])
    return fake


def invoke(tmp_path: Path, *args: str) -> Result:
    return runner.invoke(app, ["--output-dir", str(tmp_path), *args])


def machine(tmp_path: Path, slug: str = "three") -> Path:
    return tmp_path / "machines" / slug


# --------------------------------------------------------------------------- #
# Basics
# --------------------------------------------------------------------------- #
def test_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for option in ("--name", "--ip", "--profile", "--dry-run", "--force", "--config"):
        assert option in result.output
    assert "authorised" in result.output


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output


def test_no_args_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "--name" in result.output


# --------------------------------------------------------------------------- #
# Dry run
# --------------------------------------------------------------------------- #
def test_dry_run_touches_nothing_and_works_without_nmap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)  # nmap NOT installed
    popen_calls: list[object] = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: popen_calls.append(a))

    result = invoke(tmp_path, "--name", "Three", "--ip", IP, "--dry-run")

    assert result.exit_code == 0, result.output
    assert "DRY RUN" in result.output
    assert "NOT FOUND" in result.output
    assert "-p- --min-rate=1000" in result.output
    assert scanner.DRY_RUN_PORTS in result.output
    assert list(tmp_path.iterdir()) == []  # nothing created
    assert popen_calls == []  # nothing executed


def test_dry_run_warns_about_root_profile(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    result = invoke(tmp_path, "-n", "Three", "-i", IP, "--profile", "udp", "--dry-run")
    assert result.exit_code == 0
    assert "requires root" in result.output


def test_dry_run_flags_existing_readme(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    machine(tmp_path).mkdir(parents=True)
    (machine(tmp_path) / "README.md").write_text("notes", encoding="utf-8")
    result = invoke(tmp_path, "-n", "Three", "-i", IP, "--dry-run")
    assert "EXISTS" in result.output


# --------------------------------------------------------------------------- #
# Full run (mocked nmap)
# --------------------------------------------------------------------------- #
def test_full_run_creates_everything(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    result = invoke(tmp_path, "--name", "Three", "--ip", IP)

    assert result.exit_code == 0, result.output
    ws = machine(tmp_path)
    for sub in ("scans", "screenshots", "notes", "exploits"):
        assert (ws / sub).is_dir()
    for name in ("allports.xml", "allports.txt", "initial.xml", "initial.txt", "ports.txt"):
        assert (ws / "scans" / name).is_file()
    assert (ws / "scans" / "ports.txt").read_text(encoding="utf-8") == "22,80\n"

    # second nmap call only scans the open ports found by the first
    second = nmap_env.calls[1]
    assert second[second.index("-p") + 1] == "22,80"

    readme = (ws / "README.md").read_text(encoding="utf-8")
    assert "title: Three" in readme
    assert "| 80/tcp | http | Apache httpd 2.4.29 ((Ubuntu)) |" in readme
    assert "thetoppers.htb" in readme
    assert "INCOMPLETE" not in readme

    log_text = (ws / "htb-scaffolder.log").read_text(encoding="utf-8")
    assert "--min-rate=1000" in log_text  # exact commands recorded

    assert "80/tcp  http  Apache httpd" in result.output  # console summary


def test_no_open_ports_warns_and_still_writes_readme(
    tmp_path: Path, nmap_env: type[FixtureNmap]
) -> None:
    nmap_env.xml_for = {"allports.xml": "noports.xml"}

    result = invoke(tmp_path, "-n", "Ghost", "-i", "10.129.0.99")

    assert result.exit_code == 0, result.output
    assert len(nmap_env.calls) == 1  # -sCV phase skipped
    assert "No open ports" in result.output
    readme = (machine(tmp_path, "ghost") / "README.md").read_text(encoding="utf-8")
    assert "_No open ports found._" in readme
    assert "check the HTB VPN" in readme


def test_existing_readme_requires_force(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    assert invoke(tmp_path, "-n", "Three", "-i", IP).exit_code == 0
    (machine(tmp_path) / "README.md").write_text("my precious notes", encoding="utf-8")

    result = invoke(tmp_path, "-n", "Three", "-i", IP)
    assert result.exit_code == 6
    assert "--force" in result.output
    assert len(nmap_env.calls) == 2  # refused BEFORE scanning again
    assert (machine(tmp_path) / "README.md").read_text(encoding="utf-8") == "my precious notes"

    assert invoke(tmp_path, "-n", "Three", "-i", IP, "--force").exit_code == 0
    assert "title: Three" in (machine(tmp_path) / "README.md").read_text(encoding="utf-8")


def test_ctrl_c_writes_partial_readme(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    nmap_env.interrupt_on_call = 2  # during -sCV

    result = invoke(tmp_path, "-n", "Three", "-i", IP)

    assert result.exit_code == 130
    assert "interrupted" in result.output.lower()
    readme = (machine(tmp_path) / "README.md").read_text(encoding="utf-8")
    assert "INCOMPLETE SCAN" in readme
    assert "Completed phases: discovery" in readme
    assert "| 22/tcp | ssh |" in readme  # data from the completed phase is kept


# --------------------------------------------------------------------------- #
# Errors and exit codes
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("args", "code", "message"),
    [
        (["-n", "Three", "-i", "10.129.X.X"], 2, "replace the X"),
        (["-n", "../evil", "-i", IP], 2, "Invalid machine name"),
        (["-n", "Three", "-i", IP, "-p", "nope"], 2, "Unknown scan profile"),
        (["-n", "Three", "-i", IP, "-p", "udp"], 4, "requires root"),
        (["-n", "Three", "-i", IP, "-c", "missing.yaml"], 2, "Config file not found"),
    ],
)
def test_error_exit_codes(
    tmp_path: Path, nmap_env: type[FixtureNmap], args: list[str], code: int, message: str
) -> None:
    result = invoke(tmp_path, *args)
    assert result.exit_code == code, result.output
    assert message in result.output
    assert "Traceback" not in result.output
    assert nmap_env.calls == []  # validation happens before any scan


def test_nmap_missing_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    result = invoke(tmp_path, "-n", "Three", "-i", IP)
    assert result.exit_code == 3
    assert "nmap not found" in result.output
    assert not (tmp_path / "machines").exists()  # nothing half-created


def test_nmap_failure_keeps_workspace_without_readme(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing_communicate(self: FixtureNmap) -> tuple[None, str]:
        self.returncode = 1
        return None, "Something went wrong\nQUITTING!"

    monkeypatch.setattr(nmap_env, "communicate", failing_communicate)

    result = invoke(tmp_path, "-n", "Three", "-i", IP)

    assert result.exit_code == 5
    assert "Something went wrong" in result.output
    assert "no README was generated" in result.output
    assert not (machine(tmp_path) / "README.md").exists()


def test_public_ip_warning(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    result = invoke(tmp_path, "-n", "Three", "-i", "8.8.8.8", "--dry-run")
    assert "public IP" in result.output
    assert "authorised" in result.output


def test_vpn_warning_on_linux(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.platform", "linux")
    monkeypatch.setattr(scanner, "vpn_interfaces", lambda *a: [])
    result = invoke(tmp_path, "-n", "Three", "-i", IP, "--dry-run")
    assert "VPN" in result.output


def test_ctrl_c_in_first_phase_writes_partial_readme_without_data(
    tmp_path: Path, nmap_env: type[FixtureNmap]
) -> None:
    # The most common real case: you stop the long -p- sweep.
    nmap_env.interrupt_on_call = 1

    result = invoke(tmp_path, "-n", "Three", "-i", IP)

    assert result.exit_code == 130
    assert len(nmap_env.calls) == 1  # phase 2 never started
    readme = (machine(tmp_path) / "README.md").read_text(encoding="utf-8")
    assert "Completed phases: none" in readme
    assert "allports.txt, allports.xml" in readme  # incomplete files are named
    assert "_No open ports found._" in readme


def test_ctrl_c_outside_nmap(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("htb_scaffolder.cli.create_workspace", interrupted)
    result = invoke(tmp_path, "-n", "Three", "-i", IP)
    assert result.exit_code == 130
    assert "Interrupted by user" in result.output


def test_run_as_root_uses_syn_scan_and_restores_owner(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scanner, "is_root", lambda: True)
    restored: list[Path] = []

    def fake_restore(ws: Any, created: list[Path]) -> bool:
        restored.append(ws.root)
        return True

    monkeypatch.setattr("htb_scaffolder.cli.restore_sudo_owner", fake_restore)

    result = invoke(tmp_path, "-n", "Three", "-i", IP, "-v")

    assert result.exit_code == 0, result.output
    assert all("-sT" not in call for call in nmap_env.calls)  # root: nmap's SYN default
    assert restored == [machine(tmp_path)]
    assert "Ownership" in result.output  # -v shows the debug line


def test_owner_restored_even_when_scan_fails(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    nmap_env.interrupt_on_call = 1
    restored: list[bool] = []

    def fake_restore(ws: Any, created: list[Path]) -> bool:
        restored.append(True)
        return True

    monkeypatch.setattr("htb_scaffolder.cli.restore_sudo_owner", fake_restore)
    assert invoke(tmp_path, "-n", "Three", "-i", IP).exit_code == 130
    assert restored == [True]  # the finally block ran


def test_quick_profile_single_phase(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    nmap_env.xml_for = {"initial.xml": "services.xml"}

    result = invoke(tmp_path, "-n", "Three", "-i", IP, "--profile", "quick")

    assert result.exit_code == 0, result.output
    assert len(nmap_env.calls) == 1
    assert "-p-" not in nmap_env.calls[0]
    scans = machine(tmp_path) / "scans"
    assert (scans / "ports.txt").read_text(encoding="utf-8") == "22,80\n"
    readme = (machine(tmp_path) / "README.md").read_text(encoding="utf-8")
    assert "(`quick` profile)" in readme
    assert "| 22/tcp | ssh |" in readme


def test_user_config_profile_via_cli(tmp_path: Path, nmap_env: type[FixtureNmap]) -> None:
    cfg = tmp_path / "my.yaml"
    cfg.write_text(
        "profiles:\n  web:\n    description: web ports\n    phases:\n"
        "      - {name: web, args: ['-Pn', '-p', '80,443', '-sV'], output: initial}\n",
        encoding="utf-8",
    )
    nmap_env.xml_for = {"initial.xml": "services.xml"}

    result = invoke(tmp_path, "-n", "Three", "-i", IP, "-c", str(cfg), "-p", "web")

    assert result.exit_code == 0, result.output
    assert "80,443" in nmap_env.calls[0]


def test_unexpected_error_is_reported_cleanly(
    tmp_path: Path, nmap_env: type[FixtureNmap], monkeypatch: pytest.MonkeyPatch
) -> None:
    def bug(*args: object, **kwargs: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(scanner, "run_scan", bug)
    result = invoke(tmp_path, "-n", "Three", "-i", IP)
    assert result.exit_code == 1
    assert "Unexpected error: RuntimeError: boom" in result.output
