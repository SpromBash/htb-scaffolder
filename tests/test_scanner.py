"""Tests for the scanner. subprocess.Popen is replaced by a fake: no nmap needed."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from htb_scaffolder import scanner
from htb_scaffolder.config import ScanPhase, ScanProfile, load_config
from htb_scaffolder.errors import (
    NmapNotFoundError,
    PrivilegeError,
    ScanError,
    ScanInterruptedError,
)

IP = "10.129.1.2"


# --------------------------------------------------------------------------- #
# Fake subprocess.Popen
# --------------------------------------------------------------------------- #
class FakePopen:
    """Stands in for subprocess.Popen and imitates nmap writing its -oX file."""

    calls: list[list[str]] = []
    returncode_value = 0
    stderr_value = ""
    write_xml = True
    interrupt_on_call: int | None = None  # 1-based call number that "gets Ctrl+C"
    terminated = 0

    def __init__(self, cmd: list[str], **kwargs: Any) -> None:
        type(self).calls.append(cmd)
        self.cmd = cmd
        self.kwargs = kwargs
        self.returncode = self.returncode_value

    def communicate(self) -> tuple[None, str]:
        if type(self).interrupt_on_call == len(type(self).calls):
            raise KeyboardInterrupt
        if self.write_xml:
            xml = Path(self.cmd[self.cmd.index("-oX") + 1])
            xml.write_text("<nmaprun/>", encoding="utf-8")
        return None, self.stderr_value

    def terminate(self) -> None:
        type(self).terminated += 1

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode

    def kill(self) -> None:  # pragma: no cover - only after a wait timeout
        pass


@pytest.fixture()
def fake_popen(monkeypatch: pytest.MonkeyPatch) -> type[FakePopen]:
    # Fresh class attributes for every test.
    fake = type("FakePopenT", (FakePopen,), {"calls": [], "terminated": 0})
    monkeypatch.setattr(subprocess, "Popen", fake)
    return fake


def ports_by_file(mapping: dict[str, Sequence[int]]) -> scanner.PortExtractor:
    """A fake parser: returns ports according to the XML file name."""

    def extract(xml: Path) -> Sequence[int]:
        return mapping.get(xml.name, ())

    return extract


@pytest.fixture()
def default_profile() -> ScanProfile:
    return load_config(search_user_config=False).get_profile("default")


# --------------------------------------------------------------------------- #
# Environment checks
# --------------------------------------------------------------------------- #
def test_find_nmap_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: None)
    with pytest.raises(NmapNotFoundError, match="apt install nmap"):
        scanner.find_nmap("nmap")


def test_find_nmap_present(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _name: "/usr/bin/nmap")
    assert scanner.find_nmap("nmap") == "/usr/bin/nmap"


@pytest.mark.parametrize(("euid", "expected"), [(0, True), (1000, False)])
def test_is_root_on_linux(monkeypatch: pytest.MonkeyPatch, euid: int, expected: bool) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: euid, raising=False)
    assert scanner.is_root() is expected


def test_is_root_false_on_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    assert scanner.is_root() is False


def test_check_privileges() -> None:
    udp = load_config(search_user_config=False).get_profile("udp")
    with pytest.raises(PrivilegeError, match="sudo"):
        scanner.check_privileges(udp, root=False)
    scanner.check_privileges(udp, root=True)  # no error


def test_vpn_interfaces(tmp_path: Path) -> None:
    for name in ("lo", "eth0", "tun0", "wg0"):
        (tmp_path / name).mkdir()
    assert scanner.vpn_interfaces(tmp_path) == ["tun0", "wg0"]
    assert scanner.vpn_interfaces(tmp_path / "missing") == []


# --------------------------------------------------------------------------- #
# Command building
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("args", "root", "expected_first"),
    [
        (("-Pn", "-p-"), False, "-sT"),  # unprivileged: explicit connect scan
        (("-Pn", "-p-"), True, "-Pn"),  # root: nmap's default SYN scan
        (("-Pn", "-sCV"), False, "-sT"),  # -sCV is not a scan type
        (("-sU", "-Pn"), False, "-sU"),  # explicit scan type is respected
    ],
)
def test_effective_args(args: tuple[str, ...], root: bool, expected_first: str) -> None:
    phase = ScanPhase(name="p", args=args, output="o")
    assert scanner.effective_args(phase, root)[0] == expected_first


def test_build_command_substitutes_ports_and_outputs(tmp_path: Path) -> None:
    phase = ScanPhase(name="services", args=("-Pn", "-sCV", "-p", "{ports}"), output="initial")

    cmd = scanner.build_command("nmap", phase, IP, tmp_path, root=True, ports=[22, 80])

    assert cmd == [
        "nmap", "-Pn", "-sCV", "-p", "22,80",
        "-oN", str(tmp_path / "initial.txt"),
        "-oX", str(tmp_path / "initial.xml"),
        IP,
    ]


def test_plan_scan_uses_placeholder(default_profile: ScanProfile, tmp_path: Path) -> None:
    discovery, services = scanner.plan_scan(default_profile, "nmap", IP, tmp_path, root=False)

    assert discovery[:5] == ["nmap", "-sT", "-Pn", "-p-", "--min-rate=1000"]
    assert scanner.DRY_RUN_PORTS in services
    assert services[-1] == IP


# --------------------------------------------------------------------------- #
# run_scan
# --------------------------------------------------------------------------- #
def test_run_default_profile_two_phases(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    scans = tmp_path / "scans"
    result = scanner.run_scan(
        default_profile, IP, scans,
        nmap="nmap", root=True,
        extract_ports=ports_by_file({"allports.xml": [80, 22], "initial.xml": [22, 80]}),
    )

    first, second = fake_popen.calls
    assert "-p-" in first
    assert second[second.index("-p") + 1] == "22,80"  # only the open ports
    assert (scans / "ports.txt").read_text(encoding="utf-8") == "22,80\n"
    assert result.open_ports == (22, 80)
    assert result.final_xml == scans / "initial.xml"
    assert [p.status for p in result.phases] == ["completed", "completed"]
    # no shell: argv list, stderr captured, stdout inherited (live nmap output)
    assert first[0] == "nmap"


def test_run_without_open_ports_skips_service_phase(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    result = scanner.run_scan(
        default_profile, IP, tmp_path,
        nmap="nmap", root=False, extract_ports=ports_by_file({}),
    )

    assert len(fake_popen.calls) == 1
    assert [p.status for p in result.phases] == ["completed", "skipped"]
    assert result.open_ports == ()
    assert result.final_xml == tmp_path / "allports.xml"
    assert (tmp_path / "ports.txt").read_text(encoding="utf-8") == "\n"


def test_nmap_failure_raises_scan_error(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    fake_popen.returncode_value = 1
    fake_popen.stderr_value = "Failed to resolve something\nQUITTING!"
    with pytest.raises(ScanError, match=r"exit code 1\):\nFailed to resolve"):
        scanner.run_scan(
            default_profile, IP, tmp_path, nmap="nmap", root=True,
            extract_ports=ports_by_file({}),
        )


def test_nmap_root_error_becomes_privilege_error(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    fake_popen.returncode_value = 1
    fake_popen.stderr_value = (
        "You requested a scan type which requires root privileges.\nQUITTING!"
    )
    with pytest.raises(PrivilegeError, match="needs root"):
        scanner.run_scan(
            default_profile, IP, tmp_path, nmap="nmap", root=False,
            extract_ports=ports_by_file({}),
        )


def test_nmap_warnings_on_success_are_logged(
    fake_popen: type[FakePopen],
    default_profile: ScanProfile,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    fake_popen.stderr_value = "Warning: 10.129.1.2 giving up on port because retransmission cap hit"

    result = scanner.run_scan(
        default_profile, IP, tmp_path, nmap="nmap", root=True,
        extract_ports=ports_by_file({"allports.xml": [22]}),
    )

    assert len(result.completed) == 2  # a warning is not a failure
    assert "retransmission cap hit" in caplog.text


def test_missing_xml_raises(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    fake_popen.write_xml = False
    with pytest.raises(ScanError, match="did not write"):
        scanner.run_scan(
            default_profile, IP, tmp_path, nmap="nmap", root=True,
            extract_ports=ports_by_file({}),
        )


def test_ctrl_c_in_second_phase_reports_progress(
    fake_popen: type[FakePopen], default_profile: ScanProfile, tmp_path: Path
) -> None:
    fake_popen.interrupt_on_call = 2

    with pytest.raises(ScanInterruptedError) as excinfo:
        scanner.run_scan(
            default_profile, IP, tmp_path, nmap="nmap", root=True,
            extract_ports=ports_by_file({"allports.xml": [22]}),
        )

    err = excinfo.value
    assert err.exit_code == 130
    assert err.completed_phases == ("discovery",)
    assert err.completed_xml == tmp_path / "allports.xml"
    assert err.partial_files == (tmp_path / "initial.txt", tmp_path / "initial.xml")
    assert fake_popen.terminated == 1  # nmap was stopped, no orphan process
    assert (tmp_path / "ports.txt").exists()  # phase-1 work is kept


def test_stop_kills_after_timeout() -> None:
    class Stubborn:
        killed = False
        waits = 0

        def terminate(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            self.waits += 1
            if timeout is not None:
                raise subprocess.TimeoutExpired("nmap", timeout)
            return -9

        def kill(self) -> None:
            self.killed = True

    proc = Stubborn()
    scanner._stop(proc)  # type: ignore[arg-type]
    assert proc.killed is True
