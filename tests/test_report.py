"""Tests for the README generator."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import yaml

from htb_scaffolder.parser import Port, parse_nmap_xml
from htb_scaffolder.report import (
    OS_PLACEHOLDER,
    ReportData,
    display_command,
    os_family,
    ports_table,
    render_readme,
    write_readme,
)
from htb_scaffolder.workspace import make_target

IP = "10.129.0.10"
FIXED_TIME = datetime(2026, 11, 20, 10, 5, 0)


def front_matter(text: str) -> dict[str, Any]:
    assert text.startswith("---\n")
    block = text.split("---\n", 2)[1]
    data = yaml.safe_load(block)
    assert isinstance(data, dict)
    return data


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    return tmp_path / "machines" / "three"


@pytest.fixture()
def full_data(fixtures_dir: Path, root: Path) -> ReportData:
    scans = root / "scans"
    return ReportData(
        target=make_target("Three", IP),
        profile="default",
        run=parse_nmap_xml(fixtures_dir / "services.xml"),
        commands=[
            ["/usr/bin/nmap", "-sT", "-Pn", "-p-", "--min-rate=1000",
             "-oN", str(scans / "allports.txt"), "-oX", str(scans / "allports.xml"), IP],
            ["/usr/bin/nmap", "-sT", "-Pn", "-sCV", "-p", "22,80",
             "-oN", str(scans / "initial.txt"), "-oX", str(scans / "initial.xml"), IP],
        ],
        scan_files=[scans / "initial.txt", scans / "initial.xml", scans / "ports.txt"],
        generated=FIXED_TIME,
    )


# --------------------------------------------------------------------------- #
# Full render
# --------------------------------------------------------------------------- #
def test_front_matter_is_valid_yaml_compatible_with_htb_writeups(
    full_data: ReportData, root: Path
) -> None:
    meta = front_matter(render_readme(full_data, root))

    assert set(meta) == {"title", "tags", "date", "techniques"}
    assert meta["title"] == "Three"
    assert meta["tags"][0] == "Linux"  # guessed from the ssh banner
    assert meta["tags"][1].startswith("<Difficulty")  # left for the user
    assert meta["date"] == "<YYYY-MM-DD>"


def test_required_sections_in_order(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)
    headings = [
        "## Summary",
        "## 1. Enumeration",
        "## 2. Foothold / Exploitation",
        "## 3. Privilege Escalation",
        "## Flag",
        "## Lessons learned",
    ]
    positions = [text.index(h) for h in headings]
    assert positions == sorted(positions)


def test_ports_and_versions_inserted(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)
    assert "| 22/tcp | ssh | OpenSSH 7.6p1 Ubuntu 4ubuntu0.7 (Ubuntu Linux; protocol 2.0) |" in text
    assert "| 80/tcp | http | Apache httpd 2.4.29 ((Ubuntu)) |" in text


def test_commands_are_relative_and_do_not_leak_local_paths(
    full_data: ReportData, root: Path
) -> None:
    text = render_readme(full_data, root)

    assert (
        "nmap -sT -Pn -p- --min-rate=1000 -oN scans/allports.txt "
        f"-oX scans/allports.xml {IP}"
    ) in text
    assert "nmap -sT -Pn -sCV -p 22,80 -oN scans/initial.txt" in text
    assert str(root) not in text  # no /home/<user>/... in the README
    assert "/usr/bin/nmap" not in text


def test_secret_markers_and_publishing_checklist(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)

    assert "PRIVATE WORKING COPY" in text
    assert f"Real IP ({IP}) replaced with 10.129.x.x" in text
    assert "`<path/to/user.txt>` → `<REDACTED>`" in text
    assert "`<path/to/root.txt>` → `<REDACTED>`" in text
    assert "`<user>:<REDACTED>`" in text
    assert "2026-11-20 10:05:00" in text


def test_vhost_hint_and_script_output(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)

    assert f"echo '{IP} thetoppers.htb' | sudo tee -a /etc/hosts" in text
    assert "| http-title: Did not follow redirect to http://thetoppers.htb/" in text
    assert "| ssh-hostkey: 2048 17:8b" in text
    assert "|   256 e6:0f" in text  # multi-line output keeps nmap's indentation


def test_scan_files_listed_relative(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)
    assert "`scans/initial.txt`, `scans/initial.xml`, `scans/ports.txt`" in text


def test_no_placeholder_left_unsubstituted(full_data: ReportData, root: Path) -> None:
    text = render_readme(full_data, root)
    assert "$" not in text


# --------------------------------------------------------------------------- #
# Degraded cases
# --------------------------------------------------------------------------- #
def test_no_scan_data_and_notes(root: Path) -> None:
    data = ReportData(
        target=make_target("Ghost", "10.129.0.99"),
        profile="default",
        run=None,
        commands=[],
        scan_files=[],
        notes=["No open ports were found. Is the VPN up?", "Second warning"],
        generated=FIXED_TIME,
    )
    text = render_readme(data, root)

    assert "_No open ports found._" in text
    assert "> **Warning:** No open ports were found. Is the VPN up?" in text
    assert "> **Warning:** Second warning" in text
    assert "# no nmap command was executed" in text
    assert front_matter(text)["tags"][0] == OS_PLACEHOLDER
    assert "**OS:** <OS>" in text
    assert "/etc/hosts" not in text
    assert "Script output" not in text


def test_no_open_ports_fixture(fixtures_dir: Path, root: Path) -> None:
    data = ReportData(
        target=make_target("Ghost", "10.129.0.99"),
        profile="default",
        run=parse_nmap_xml(fixtures_dir / "noports.xml"),
        commands=[],
        scan_files=[],
        generated=FIXED_TIME,
    )
    assert "_No open ports found._" in render_readme(data, root)


# --------------------------------------------------------------------------- #
# Building blocks
# --------------------------------------------------------------------------- #
def test_ports_table_escapes_pipes() -> None:
    port = Port(8080, "tcp", "open", "http", "Weird|Server", "1.0")
    assert "Weird\\|Server 1.0" in ports_table([port])


@pytest.mark.parametrize(
    ("guess", "tag"),
    [
        ("Linux", "Linux"),
        ("Microsoft Windows Server 2019", "Windows"),
        ("FreeBSD", OS_PLACEHOLDER),
        (None, OS_PLACEHOLDER),
    ],
)
def test_os_family(guess: str | None, tag: str) -> None:
    assert os_family(guess) == tag


def test_paths_outside_workspace_are_kept_as_is(tmp_path: Path, fixtures_dir: Path) -> None:
    root = tmp_path / "machines" / "three"
    outside = tmp_path / "elsewhere" / "scan.xml"
    data = ReportData(
        target=make_target("Three", IP),
        profile="default",
        run=None,
        commands=[["nmap", "-oX", str(outside), IP]],
        scan_files=[outside, Path("relative/file.txt")],
        generated=FIXED_TIME,
    )
    text = render_readme(data, root)
    assert outside.as_posix() in text  # in scan files list
    assert str(outside) in text  # in the command
    assert "`relative/file.txt`" in text


def test_display_command_quotes_only_when_needed(tmp_path: Path) -> None:
    cmd = ["C:\\nmap\\nmap.exe", "--script", "http-title and safe", str(tmp_path / "x.xml")]
    assert display_command(cmd, tmp_path) == "nmap --script 'http-title and safe' x.xml"
    assert display_command([], tmp_path) == ""


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #
def test_write_readme_atomic(tmp_path: Path) -> None:
    target = tmp_path / "ws" / "README.md"
    write_readme(target, "first")
    write_readme(target, "second\n")

    assert target.read_text(encoding="utf-8") == "second\n"
    assert [p.name for p in target.parent.iterdir()] == ["README.md"]  # no temp left over


def test_write_readme_cleans_temp_on_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(src: str, dst: str) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("os.replace", boom)
    with pytest.raises(KeyboardInterrupt):
        write_readme(tmp_path / "README.md", "text")
    assert list(tmp_path.iterdir()) == []
