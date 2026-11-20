"""Tests for the logging setup."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest

from htb_scaffolder.log import LOGGER_NAME, add_file_handler, get_logger, setup_logging


def test_console_uses_prefixes_and_level(capsys: pytest.CaptureFixture[str]) -> None:
    setup_logging("INFO")
    log = get_logger("scanner")

    log.debug("hidden")
    log.info("hello")
    log.warning("careful")

    err = capsys.readouterr().err
    assert "[*] hello" in err
    assert "[!] careful" in err
    assert "hidden" not in err


def test_setup_twice_does_not_duplicate_handlers() -> None:
    setup_logging()
    setup_logging()
    assert len(logging.getLogger(LOGGER_NAME).handlers) == 1


def test_file_handler_records_debug(tmp_path: Path) -> None:
    setup_logging("WARNING")
    log_file = add_file_handler(tmp_path / "ws" / "htb-scaffolder.log")

    get_logger(__name__).debug("nmap -Pn -p- 10.10.10.10")

    for handler in logging.getLogger(LOGGER_NAME).handlers:
        handler.flush()
    content = log_file.read_text(encoding="utf-8")
    assert "DEBUG" in content
    assert "nmap -Pn -p- 10.10.10.10" in content


def test_get_logger_names() -> None:
    assert get_logger().name == "htb_scaffolder"
    assert get_logger("htb_scaffolder.parser").name == "htb_scaffolder.parser"
    assert get_logger("x").name == "htb_scaffolder.x"
