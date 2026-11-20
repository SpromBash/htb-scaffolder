"""Tests for target validation and workspace creation."""

from __future__ import annotations

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from htb_scaffolder.config import load_config
from htb_scaffolder.errors import InvalidTargetError, WorkspaceExistsError
from htb_scaffolder.workspace import (
    create_workspace,
    ensure_writable,
    make_target,
    plan_workspace,
    restore_sudo_owner,
    slugify,
    validate_ip,
)


@pytest.mark.parametrize(
    ("name", "slug"),
    [("Three", "three"), ("  Meow ", "meow"), ("Sea Side", "sea-side"), ("box_01", "box_01")],
)
def test_slugify(name: str, slug: str) -> None:
    assert slugify(name) == slug


@pytest.mark.parametrize("name", ["", "../etc", "a/b", "-dash", "x" * 65, "ñandú"])
def test_slugify_rejects(name: str) -> None:
    with pytest.raises(InvalidTargetError):
        slugify(name)


@pytest.mark.parametrize(
    ("ip", "normalised"),
    [
        ("10.129.4.5", "10.129.4.5"),
        (" 10.10.11.2 ", "10.10.11.2"),
        ("dead:beef::1", "dead:beef::1"),
    ],
)
def test_validate_ip(ip: str, normalised: str) -> None:
    assert validate_ip(ip) == normalised


def test_validate_ip_hints_placeholder() -> None:
    with pytest.raises(InvalidTargetError, match="replace the X"):
        validate_ip("10.129.X.X")


@pytest.mark.parametrize("ip", ["", "300.1.1.1", "10.129.1", "three.htb", "10.129.1.1; rm -rf /"])
def test_validate_ip_rejects(ip: str) -> None:
    with pytest.raises(InvalidTargetError):
        validate_ip(ip)


def test_target_privacy_flag() -> None:
    assert make_target("Three", "10.129.1.1").is_private is True
    assert make_target("Three", "8.8.8.8").is_private is False


def test_workspace_paths_and_creation(tmp_path: Path) -> None:
    cfg = replace(load_config(search_user_config=False), output_dir=tmp_path)
    ws = plan_workspace(cfg, make_target("Three", "10.129.1.1"))

    assert ws.root == tmp_path / "machines" / "three"
    assert not ws.root.exists()  # planning creates nothing (needed for --dry-run)

    created = create_workspace(ws)

    for sub in ("scans", "screenshots", "notes", "exploits"):
        assert (ws.root / sub).is_dir()
    assert ws.root in created
    assert create_workspace(ws) == []  # idempotent


def test_scans_dir_always_created(tmp_path: Path) -> None:
    cfg = replace(load_config(search_user_config=False), output_dir=tmp_path, subdirs=("notes",))
    ws = plan_workspace(cfg, make_target("Three", "10.129.1.1"))
    create_workspace(ws)
    assert ws.scans.is_dir()


def test_restore_sudo_owner(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = replace(load_config(search_user_config=False), output_dir=tmp_path)
    ws = plan_workspace(cfg, make_target("Three", "10.129.1.1"))
    created = create_workspace(ws)
    ws.readme.write_text("x", encoding="utf-8")

    chowned: list[tuple[Path, int, int]] = []
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        os, "chown", lambda p, u, g, follow_symlinks=True: chowned.append((p, u, g)),
        raising=False,
    )
    monkeypatch.setenv("SUDO_UID", "1000")
    monkeypatch.setenv("SUDO_GID", "1000")

    assert restore_sudo_owner(ws, created) is True
    paths = {p for p, _, _ in chowned}
    assert ws.root.parent in paths  # machines/ was created by this run
    assert ws.readme in paths and ws.scans in paths
    assert all((u, g) == (1000, 1000) for _, u, g in chowned)


def test_restore_sudo_owner_noop_without_sudo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = replace(load_config(search_user_config=False), output_dir=tmp_path)
    ws = plan_workspace(cfg, make_target("Three", "10.129.1.1"))
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.delenv("SUDO_UID", raising=False)
    assert restore_sudo_owner(ws, []) is False


def test_existing_readme_needs_force(tmp_path: Path) -> None:
    cfg = replace(load_config(search_user_config=False), output_dir=tmp_path)
    ws = plan_workspace(cfg, make_target("Three", "10.129.1.1"))
    create_workspace(ws)
    ws.readme.write_text("my notes", encoding="utf-8")

    with pytest.raises(WorkspaceExistsError, match="--force"):
        ensure_writable(ws, force=False)
    ensure_writable(ws, force=True)  # no error
