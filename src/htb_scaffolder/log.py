"""Logging setup: short prefixed messages on the console, full detail in a file.

Named ``log.py`` (not ``logging.py``) on purpose: a module called ``logging``
inside the package would shadow the standard library module and break imports
in confusing ways.

Usage::

    logger = setup_logging("INFO")            # console only, at program start
    add_file_handler(workspace / "htb-scaffolder.log")   # once the folder exists
    log = get_logger(__name__)                # in every module
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

LOGGER_NAME = "htb_scaffolder"

# Classic pentest-tool prefixes; plain ASCII so they render on any terminal.
_PREFIXES = {
    logging.DEBUG: "[d]",
    logging.INFO: "[*]",
    logging.WARNING: "[!]",
    logging.ERROR: "[x]",
    logging.CRITICAL: "[x]",
}

_FILE_FORMAT = "%(asctime)s %(levelname)-8s %(name)s: %(message)s"


class ConsoleFormatter(logging.Formatter):
    """Formats records as ``[*] message``."""

    def format(self, record: logging.LogRecord) -> str:
        prefix = _PREFIXES.get(record.levelno, "[?]")
        return f"{prefix} {record.getMessage()}"


def get_logger(name: str | None = None) -> logging.Logger:
    """Return the package logger or one of its children.

    ``get_logger(__name__)`` from ``htb_scaffolder.scanner`` gives the logger
    ``htb_scaffolder.scanner``, which inherits the handlers configured here.
    """
    if name is None or name == LOGGER_NAME:
        return logging.getLogger(LOGGER_NAME)
    if name.startswith(LOGGER_NAME + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{LOGGER_NAME}.{name}")


def setup_logging(level: str = "INFO") -> logging.Logger:
    """(Re)configure the package logger with a console handler.

    Safe to call more than once: previous handlers are removed first, so
    messages are never printed twice.
    """
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(logging.DEBUG)  # handlers filter; the logger lets everything through
    _remove_handlers(logger)

    console = logging.StreamHandler(sys.stderr)
    console.setLevel(level.upper())
    console.setFormatter(ConsoleFormatter())
    logger.addHandler(console)

    # Don't also send records to the root logger (avoids duplicates if some
    # library configured it).
    logger.propagate = False
    return logger


def add_file_handler(path: Path) -> Path:
    """Also log everything (DEBUG and up) to ``path``, appending."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setLevel(logging.DEBUG)
    handler.setFormatter(logging.Formatter(_FILE_FORMAT))
    logging.getLogger(LOGGER_NAME).addHandler(handler)
    return path


def reset_logging() -> None:
    """Remove all handlers and restore defaults (used by tests)."""
    logger = logging.getLogger(LOGGER_NAME)
    _remove_handlers(logger)
    logger.setLevel(logging.NOTSET)
    logger.propagate = True


def _remove_handlers(logger: logging.Logger) -> None:
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
