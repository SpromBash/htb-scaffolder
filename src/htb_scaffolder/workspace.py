"""Target validation and the on-disk machine workspace.

Kept separate from the scanner: deciding *where* files go and whether the
user's input is valid is independent from *running* nmap, and keeping it apart
makes both easy to test.
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from htb_scaffolder.config import Config
from htb_scaffolder.errors import InvalidTargetError, WorkspaceExistsError

SCANS_DIR = "scans"
README_NAME = "README.md"
LOG_NAME = "htb-scaffolder.log"

_SLUG = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


@dataclass(frozen=True)
class Target:
    """A validated HTB machine."""

    name: str  # as typed by the user, used in titles ("Three")
    slug: str  # folder name ("three")
    ip: str  # normalised IP address

    @property
    def is_private(self) -> bool:
        """True for private/lab ranges (HTB uses 10.10.x.x / 10.129.x.x)."""
        return ipaddress.ip_address(self.ip).is_private


def slugify(name: str) -> str:
    """Turn a machine name into a safe folder name: lowercase, spaces -> '-'."""
    slug = re.sub(r"\s+", "-", name.strip().lower())
    if not _SLUG.match(slug):
        raise InvalidTargetError(
            f"Invalid machine name '{name}': use letters, digits, '-' or '_' "
            "(max 64 characters)"
        )
    return slug


def validate_ip(ip: str) -> str:
    """Return the normalised IP or raise :class:`InvalidTargetError`."""
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        hint = " (did you forget to replace the X's?)" if "x" in ip.lower() else ""
        raise InvalidTargetError(f"'{ip}' is not a valid IP address{hint}") from None


def make_target(name: str, ip: str) -> Target:
    return Target(name=name.strip(), slug=slugify(name), ip=validate_ip(ip))


@dataclass(frozen=True)
class Workspace:
    """Paths of one machine workspace (nothing is created by building it)."""

    root: Path
    subdirs: tuple[str, ...]

    @property
    def scans(self) -> Path:
        return self.root / SCANS_DIR

    @property
    def readme(self) -> Path:
        return self.root / README_NAME

    @property
    def log_file(self) -> Path:
        return self.root / LOG_NAME

    @property
    def directories(self) -> tuple[Path, ...]:
        """Every folder to create. ``scans`` is always included: the scanner needs it."""
        names = dict.fromkeys((*self.subdirs, SCANS_DIR))  # ordered, de-duplicated
        return (self.root, *(self.root / n for n in names))


def plan_workspace(config: Config, target: Target) -> Workspace:
    base = config.output_dir.absolute()
    return Workspace(root=base / config.machines_dir / target.slug, subdirs=config.subdirs)


def ensure_writable(workspace: Workspace, *, force: bool) -> None:
    """Refuse to touch a workspace that already has a README, unless forced.

    Checked *before* scanning so we never spend minutes on nmap only to fail
    at the end.
    """
    if workspace.readme.exists() and not force:
        raise WorkspaceExistsError(
            f"{workspace.readme} already exists. Use --force to overwrite it "
            "(scans will be overwritten too)."
        )


def create_workspace(workspace: Workspace) -> list[Path]:
    """Create all folders; return the ones that did not exist before.

    The parent ``machines/`` folder is included in the result when this call
    creates it, so :func:`restore_sudo_owner` knows it may hand it back too.
    """
    created: list[Path] = []
    if not workspace.root.parent.exists():
        created.append(workspace.root.parent)
    for directory in workspace.directories:
        if not directory.exists():
            directory.mkdir(parents=True)
            created.append(directory)
    return created


def restore_sudo_owner(workspace: Workspace, created: list[Path]) -> bool:
    """Give the workspace back to the real user when running under ``sudo``.

    Without this, a ``sudo htb-scaffolder ...`` run (needed for UDP / SYN scans)
    leaves every file owned by root, and you could not edit your own README
    without sudo. sudo exports the invoking user's ids as SUDO_UID / SUDO_GID.

    Only touches the workspace tree and folders this run created. Returns True
    if ownership was changed.
    """
    if sys.platform == "win32":
        return False
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() != 0 or not uid or not gid:
        return False
    owner, group = int(uid), int(gid)
    paths = dict.fromkeys([*created, workspace.root])
    if workspace.root.exists():
        paths.update(dict.fromkeys(workspace.root.rglob("*")))
    for path in paths:
        if path.exists():
            os.chown(path, owner, group, follow_symlinks=False)
    return True
