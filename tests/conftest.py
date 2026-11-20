"""Shared pytest fixtures."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest

from htb_scaffolder.log import reset_logging

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def _isolate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[None]:
    """Keep every test hermetic.

    * Point XDG_CONFIG_HOME to an empty temp dir so a real
      ~/.config/htb-scaffolder/config.yaml on the dev machine never leaks in.
    * Reset the package logger after each test so handlers don't pile up.
    """
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    yield
    reset_logging()


@pytest.fixture()
def fixtures_dir() -> Path:
    return FIXTURES
