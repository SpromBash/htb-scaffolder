"""Load and validate the YAML configuration.

Lookup order (first match wins as the *user* layer, always merged over the
bundled defaults):

1. the path given with ``--config`` (must exist);
2. ``$XDG_CONFIG_HOME/htb-scaffolder/config.yaml`` (``~/.config/...`` by default);
3. nothing: the bundled ``data/default_config.yaml`` is used alone.

The raw YAML is turned into frozen dataclasses so the rest of the code works
with typed, already-validated values instead of loose dictionaries.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from htb_scaffolder.errors import ConfigError

PORTS_PLACEHOLDER = "{ports}"
# Output flags are managed by the tool itself (it decides where files go).
FORBIDDEN_ARGS = ("-oN", "-oX", "-oG", "-oA", "-oS", "-oM")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
# Folder / file basenames: letters, digits, dot, dash, underscore. No slashes,
# so a config value can never escape the workspace (no "../../etc").
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")

APP_DIR_NAME = "htb-scaffolder"
CONFIG_FILE_NAME = "config.yaml"


@dataclass(frozen=True)
class ScanPhase:
    """One nmap invocation inside a profile."""

    name: str
    args: tuple[str, ...]
    output: str

    @property
    def needs_ports(self) -> bool:
        """True if this phase depends on ports discovered by earlier phases."""
        return any(PORTS_PLACEHOLDER in arg for arg in self.args)


@dataclass(frozen=True)
class ScanProfile:
    """A named sequence of scan phases."""

    name: str
    description: str
    requires_root: bool
    phases: tuple[ScanPhase, ...]


@dataclass(frozen=True)
class Config:
    """Fully validated configuration."""

    output_dir: Path
    machines_dir: str
    subdirs: tuple[str, ...]
    nmap_path: str
    log_level: str
    default_profile: str
    profiles: dict[str, ScanProfile]
    sources: tuple[str, ...]

    def get_profile(self, name: str | None = None) -> ScanProfile:
        """Return the profile ``name`` (or the default one)."""
        key = name or self.default_profile
        try:
            return self.profiles[key]
        except KeyError:
            available = ", ".join(sorted(self.profiles))
            raise ConfigError(
                f"Unknown scan profile '{key}'. Available profiles: {available}"
            ) from None


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def user_config_path() -> Path:
    """Location of the per-user config file (it may not exist)."""
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / APP_DIR_NAME / CONFIG_FILE_NAME


def load_config(path: Path | None = None, *, search_user_config: bool = True) -> Config:
    """Load the bundled defaults, merge the user layer on top and validate.

    Args:
        path: explicit config file (``--config``). It must exist.
        search_user_config: look for ``~/.config/htb-scaffolder/config.yaml``
            when ``path`` is not given. Tests disable it to stay hermetic.
    """
    raw = _load_default_raw()
    sources = ["<bundled defaults>"]

    user_file: Path | None = None
    if path is not None:
        user_file = path.expanduser()
        if not user_file.is_file():
            raise ConfigError(f"Config file not found: {user_file}")
    elif search_user_config:
        candidate = user_config_path()
        if candidate.is_file():
            user_file = candidate

    if user_file is not None:
        user_raw = _parse_yaml(user_file.read_text(encoding="utf-8"), str(user_file))
        raw = _merge(raw, user_raw)
        sources.append(str(user_file))

    return _build_config(raw, tuple(sources))


# --------------------------------------------------------------------------- #
# Loading / merging
# --------------------------------------------------------------------------- #
def _load_default_raw() -> dict[str, Any]:
    text = (
        resources.files("htb_scaffolder")
        .joinpath("data")  # one segment per call: multi-arg joinpath is 3.11+
        .joinpath("default_config.yaml")
        .read_text(encoding="utf-8")
    )
    return _parse_yaml(text, "<bundled defaults>")


def _parse_yaml(text: str, origin: str) -> dict[str, Any]:
    try:
        # safe_load only builds plain types (dict, list, str...). yaml.load with
        # the full loader can instantiate arbitrary Python objects: never use it
        # on files you did not write.
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {origin}: {exc}") from exc
    if data is None:  # empty file
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"{origin}: top level must be a mapping (key: value)")
    return data


def _merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Shallow merge, except ``profiles`` which is merged by profile name."""
    result = dict(base)
    for key, value in override.items():
        if key == "profiles" and isinstance(value, dict) and isinstance(base.get(key), dict):
            result[key] = {**base[key], **value}
        else:
            result[key] = value
    return result


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def _build_config(raw: dict[str, Any], sources: tuple[str, ...]) -> Config:
    profiles_raw = _get(raw, "profiles", "")
    if not isinstance(profiles_raw, dict) or not profiles_raw:
        raise ConfigError("'profiles' must be a non-empty mapping")
    profiles = {
        str(name): _build_profile(str(name), body) for name, body in profiles_raw.items()
    }

    log_level = _as_str(_get(raw, "log_level", ""), "log_level").upper()
    if log_level not in LOG_LEVELS:
        raise ConfigError(f"'log_level' must be one of {', '.join(LOG_LEVELS)}")

    default_profile = _as_str(_get(raw, "default_profile", ""), "default_profile")
    if default_profile not in profiles:
        raise ConfigError(f"'default_profile' refers to unknown profile '{default_profile}'")

    subdirs = _as_str_tuple(_get(raw, "subdirs", ""), "subdirs")
    for sub in subdirs:
        _check_safe_name(sub, "subdirs")

    machines_dir = _as_str(_get(raw, "machines_dir", ""), "machines_dir")
    _check_safe_name(machines_dir, "machines_dir")

    return Config(
        output_dir=Path(_as_str(_get(raw, "output_dir", ""), "output_dir")).expanduser(),
        machines_dir=machines_dir,
        subdirs=subdirs,
        nmap_path=_as_str(_get(raw, "nmap_path", ""), "nmap_path"),
        log_level=log_level,
        default_profile=default_profile,
        profiles=profiles,
        sources=sources,
    )


def _build_profile(name: str, body: Any) -> ScanProfile:
    where = f"profiles.{name}"
    if not isinstance(body, dict):
        raise ConfigError(f"'{where}' must be a mapping")

    phases_raw = _get(body, "phases", where)
    if not isinstance(phases_raw, list) or not phases_raw:
        raise ConfigError(f"'{where}.phases' must be a non-empty list")

    phases = tuple(
        _build_phase(item, f"{where}.phases[{i}]") for i, item in enumerate(phases_raw)
    )

    if phases[0].needs_ports:
        raise ConfigError(
            f"'{where}.phases[0]' uses {PORTS_PLACEHOLDER} but no earlier phase can find ports"
        )
    outputs = [p.output for p in phases]
    if len(outputs) != len(set(outputs)):
        raise ConfigError(f"'{where}': every phase needs a different 'output' name")

    requires_root = body.get("requires_root", False)
    if not isinstance(requires_root, bool):
        raise ConfigError(f"'{where}.requires_root' must be true or false")

    return ScanProfile(
        name=name,
        description=_as_str(body.get("description", ""), f"{where}.description"),
        requires_root=requires_root,
        phases=phases,
    )


def _build_phase(item: Any, where: str) -> ScanPhase:
    if not isinstance(item, dict):
        raise ConfigError(f"'{where}' must be a mapping")
    args = _as_str_tuple(_get(item, "args", where), f"{where}.args")
    for arg in args:
        if arg.startswith(FORBIDDEN_ARGS):
            raise ConfigError(
                f"'{where}.args' must not contain output flags ({arg}): "
                "the tool chooses the output files itself"
            )
    output = _as_str(_get(item, "output", where), f"{where}.output")
    _check_safe_name(output, f"{where}.output")
    return ScanPhase(
        name=_as_str(_get(item, "name", where), f"{where}.name"),
        args=args,
        output=output,
    )


# --------------------------------------------------------------------------- #
# Small typed helpers: they narrow ``Any`` from YAML into concrete types.
# --------------------------------------------------------------------------- #
def _get(mapping: dict[str, Any], key: str, where: str) -> Any:
    if key not in mapping:
        location = f"{where}.{key}" if where else key
        raise ConfigError(f"Missing required key '{location}'")
    return mapping[key]


def _as_str(value: Any, where: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"'{where}' must be a string")
    return value


def _as_str_tuple(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"'{where}' must be a list of strings")
    return tuple(value)


def _check_safe_name(value: str, where: str) -> None:
    if not _SAFE_NAME.match(value) or value in (".", ".."):
        raise ConfigError(
            f"'{where}' value '{value}' is not a safe folder/file name "
            "(letters, digits, '.', '-', '_'; no slashes)"
        )
