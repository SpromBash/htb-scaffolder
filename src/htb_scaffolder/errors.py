"""Exception hierarchy for htb-scaffolder.

Every expected failure is a subclass of :class:`ScaffolderError` and carries an
``exit_code``. The CLI catches ``ScaffolderError`` once, prints a clean message
and exits with that code, so the user never sees a Python traceback for a
foreseeable problem (missing nmap, bad IP, Ctrl+C...).
"""

from __future__ import annotations

from pathlib import Path


class ScaffolderError(Exception):
    """Base class for all expected, user-facing errors."""

    exit_code: int = 1


class ConfigError(ScaffolderError):
    """The YAML configuration is missing, unreadable or invalid."""

    exit_code = 2


class InvalidTargetError(ScaffolderError):
    """The machine name or IP address given by the user is not valid."""

    exit_code = 2


class NmapNotFoundError(ScaffolderError):
    """The nmap binary is not installed or not on PATH."""

    exit_code = 3


class PrivilegeError(ScaffolderError):
    """The selected scan profile needs root and we are not root."""

    exit_code = 4


class ScanError(ScaffolderError):
    """nmap exited with an error or produced unusable output."""

    exit_code = 5


class NmapParseError(ScanError):
    """An nmap XML file is missing, truncated or not nmap output."""


class WorkspaceExistsError(ScaffolderError):
    """The machine workspace already has a README and --force was not given."""

    exit_code = 6


class ScanInterruptedError(ScaffolderError):
    """The user pressed Ctrl+C while nmap was running."""

    # 128 + SIGINT(2): the conventional exit status for a Ctrl+C'd process.
    exit_code = 130

    def __init__(
        self,
        message: str,
        *,
        completed_phases: tuple[str, ...] = (),
        completed_xml: Path | None = None,
        partial_files: tuple[Path, ...] = (),
    ) -> None:
        super().__init__(message)
        #: Phases that finished before the interruption.
        self.completed_phases = completed_phases
        #: XML of the last *complete* phase (usable for a partial README), if any.
        self.completed_xml = completed_xml
        #: Files nmap was writing when interrupted: incomplete, do not trust them.
        self.partial_files = partial_files
