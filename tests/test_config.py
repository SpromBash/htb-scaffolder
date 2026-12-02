"""Tests for configuration loading and validation."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from htb_scaffolder.config import Config, load_config, user_config_path
from htb_scaffolder.errors import ConfigError


def write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# Bundled defaults
# --------------------------------------------------------------------------- #
def test_defaults_load() -> None:
    cfg = load_config(search_user_config=False)

    assert isinstance(cfg, Config)
    assert cfg.default_profile == "default"
    assert cfg.subdirs == ("scans", "screenshots", "notes", "exploits")
    assert cfg.machines_dir == "machines"
    assert cfg.nmap_path == "nmap"
    assert cfg.sources == ("<bundled defaults>",)


def test_default_profile_follows_two_phase_methodology() -> None:
    profile = load_config(search_user_config=False).get_profile()

    discovery, services = profile.phases
    assert discovery.args == ("-Pn", "-p-", "--min-rate=1000")
    assert discovery.needs_ports is False
    assert services.args == ("-Pn", "-sCV", "-p", "{ports}")
    assert services.needs_ports is True
    assert services.output == "initial"
    assert profile.requires_root is False


def test_udp_profile_requires_root() -> None:
    assert load_config(search_user_config=False).get_profile("udp").requires_root is True


def test_unknown_profile_lists_available() -> None:
    cfg = load_config(search_user_config=False)
    with pytest.raises(ConfigError, match="Available profiles: default, quick, udp"):
        cfg.get_profile("nope")


# --------------------------------------------------------------------------- #
# User layer: lookup and merge
# --------------------------------------------------------------------------- #
def test_explicit_config_overrides_and_merges_profiles(tmp_path: Path) -> None:
    user = write(
        tmp_path / "my.yaml",
        """
output_dir: ~/htb
log_level: debug
profiles:
  fast:
    description: mine
    phases:
      - name: only
        args: ["-F"]
        output: fast
""",
    )
    cfg = load_config(user)

    assert cfg.output_dir == Path.home() / "htb"  # "~" expanded
    assert cfg.log_level == "DEBUG"  # case-insensitive
    assert set(cfg.profiles) == {"default", "quick", "udp", "fast"}  # merged, not replaced
    assert cfg.get_profile("fast").requires_root is False  # optional key defaulted
    assert cfg.subdirs == ("scans", "screenshots", "notes", "exploits")  # untouched
    assert cfg.sources[-1] == str(user)


def test_user_config_is_found_in_xdg_dir() -> None:
    # conftest points XDG_CONFIG_HOME at a temp dir
    write(user_config_path(), "nmap_path: /usr/local/bin/nmap\n")

    cfg = load_config()

    assert cfg.nmap_path == "/usr/local/bin/nmap"
    assert len(cfg.sources) == 2


def test_user_config_ignored_when_search_disabled() -> None:
    write(user_config_path(), "nmap_path: /other/nmap\n")
    assert load_config(search_user_config=False).nmap_path == "nmap"


def test_empty_user_file_means_defaults(tmp_path: Path) -> None:
    cfg = load_config(write(tmp_path / "empty.yaml", ""))
    assert cfg.default_profile == "default"


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #
def test_missing_explicit_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml")


def test_invalid_yaml_syntax(tmp_path: Path) -> None:
    bad = write(tmp_path / "bad.yaml", "profiles: [unclosed\n")
    with pytest.raises(ConfigError, match="Invalid YAML"):
        load_config(bad)


def test_top_level_must_be_mapping(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="top level must be a mapping"):
        load_config(write(tmp_path / "list.yaml", "- a\n- b\n"))


@pytest.mark.parametrize(
    ("yaml_text", "message"),
    [
        ("log_level: LOUD\n", "log_level"),
        ("default_profile: ghost\n", "unknown profile 'ghost'"),
        ("subdirs: scans\n", "'subdirs' must be a list of strings"),
        ("subdirs: ['../escape']\n", "not a safe folder/file name"),
        ("machines_dir: a/b\n", "not a safe folder/file name"),
        ("nmap_path: 5\n", "'nmap_path' must be a string"),
        (
            "profiles:\n  x:\n    phases:\n      - {name: a, args: ['-p', '{ports}'], output: a}\n",
            "uses {ports} but no earlier phase",
        ),
        (
            "profiles:\n  x:\n    phases:\n      - {name: a, args: ['-oX', 'f.xml'], output: a}\n",
            "must not contain output flags",
        ),
        (
            "profiles:\n  x:\n    phases:\n"
            "      - {name: a, args: [], output: same}\n"
            "      - {name: b, args: [], output: same}\n",
            "different 'output' name",
        ),
        ("profiles:\n  x:\n    phases: []\n", "non-empty list"),
        # (an empty mapping would be *merged* with the defaults, so use a wrong type)
        ("profiles: []\n", "'profiles' must be a non-empty mapping"),
        ("profiles:\n  x: just-a-string\n", "'profiles.x' must be a mapping"),
        ("profiles:\n  x:\n    phases: [nmap -p-]\n", "'profiles.x.phases[0]' must be a mapping"),
        (
            "profiles:\n  x:\n    phases:\n      - {name: a, output: a}\n",
            "'profiles.x.phases[0].args'",
        ),
        (
            "profiles:\n  x:\n    requires_root: 'yes'\n    phases:\n"
            "      - {name: a, args: [], output: a}\n",
            "requires_root' must be true or false",
        ),
    ],
)
def test_validation_errors(tmp_path: Path, yaml_text: str, message: str) -> None:
    with pytest.raises(ConfigError, match=re.escape(message)):
        load_config(write(tmp_path / "c.yaml", yaml_text))


def test_default_output_dir_is_outside_the_current_directory() -> None:
    # Workspaces hold real flags/IPs: by default they must not land in the cwd
    # (which may be a git repository) but in ~/htb-notes.
    cfg = load_config(search_user_config=False)
    assert cfg.output_dir == Path.home() / "htb-notes"
