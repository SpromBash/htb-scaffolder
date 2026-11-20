"""Smoke tests that run the installed package in a real subprocess.

Unlike the CliRunner tests (which call the Typer app in-process), these prove
the package really starts as a separate program: imports, data files bundled
in the package (default config, README template) and ``python -m``.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from htb_scaffolder import __version__


def run_module(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "htb_scaffolder", *args],
        capture_output=True,
        text=True,
        cwd=cwd,
        timeout=60,
        check=False,
    )


def test_python_m_version(tmp_path: Path) -> None:
    result = run_module("--version", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert __version__ in result.stdout


def test_python_m_dry_run_creates_nothing(tmp_path: Path) -> None:
    result = run_module("--name", "Three", "--ip", "10.129.0.10", "--dry-run", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert "DRY RUN" in result.stdout
    assert list(tmp_path.iterdir()) == []


def test_python_m_invalid_ip_exit_code(tmp_path: Path) -> None:
    result = run_module("--name", "Three", "--ip", "nope", cwd=tmp_path)
    assert result.returncode == 2
    assert "not a valid IP address" in result.stderr  # errors go to stderr
    assert "Traceback" not in result.stderr
