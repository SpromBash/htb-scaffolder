"""Generate the machine's working README from the scan results.

The template lives in ``data/readme_template.md`` and uses ``string.Template``
placeholders (``$title``, ``$ports_table``...). The standard library is enough
here: the template has no loops or conditionals, all the logic (tables,
optional sections) is plain Python below, which is also easier to test.
``Template.substitute`` (not ``safe_substitute``) is used on purpose: a
misspelt placeholder raises instead of silently leaving ``$typo`` in the file.
"""

from __future__ import annotations

import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from string import Template

from htb_scaffolder.parser import Host, NmapRun, Port
from htb_scaffolder.workspace import Target

OS_PLACEHOLDER = "<OS: Linux | Windows>"


@dataclass(frozen=True)
class ReportData:
    """Everything the README needs, already gathered by the CLI."""

    target: Target
    profile: str
    run: NmapRun | None  # parsed XML of the last completed phase (None: nothing usable)
    commands: Sequence[Sequence[str]]  # argv of every executed nmap command
    scan_files: Sequence[Path]  # files produced, absolute or relative
    notes: Sequence[str] = field(default_factory=tuple)  # warnings shown in Enumeration
    generated: datetime = field(default_factory=lambda: datetime.now().replace(microsecond=0))


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def render_readme(data: ReportData, workspace_root: Path) -> str:
    """Render the README text (nothing is written to disk)."""
    template = Template(_load_template())
    return template.substitute(build_context(data, workspace_root))


def write_readme(path: Path, text: str) -> Path:
    """Write atomically: temp file in the same folder, then ``os.replace``.

    ``os.replace`` is atomic on the same filesystem, so a crash or Ctrl+C can
    never leave a half-written README behind.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".README.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path


def build_context(data: ReportData, workspace_root: Path) -> dict[str, str]:
    """Values for every ``$placeholder`` of the template."""
    host = _main_host(data.run)
    os_guess = host.os_guess if host else None
    os_tag = os_family(os_guess)
    return {
        "title": data.target.name,
        "ip": data.target.ip,
        "generated": data.generated.isoformat(sep=" "),
        "profile": data.profile,
        "os_tag": os_tag,
        "os_display": _os_display(os_tag, os_guess),
        "scan_notes": _scan_notes(data.notes),
        "commands": "\n".join(display_command(c, workspace_root) for c in data.commands)
        or "# no nmap command was executed",
        "ports_table": ports_table(host.open_ports if host else ()),
        "hosts_section": _hosts_section(host, data.target.ip),
        "scripts_section": _scripts_section(host),
        "scan_files": ", ".join(f"`{_relative(p, workspace_root)}`" for p in data.scan_files)
        or "_none_",
    }


# --------------------------------------------------------------------------- #
# Building blocks (public: small, pure, unit-tested)
# --------------------------------------------------------------------------- #
def display_command(argv: Sequence[str], workspace_root: Path) -> str:
    """Readable command: ``nmap`` instead of its full path, workspace paths relative."""
    if not argv:
        return ""
    # Basename by hand: PurePath would not split "C:\...\nmap.exe" when running on Linux.
    parts = [argv[0].replace("\\", "/").rsplit("/", 1)[-1].removesuffix(".exe")]
    parts += [_relative_arg(arg, workspace_root) for arg in argv[1:]]
    return " ".join(_quote(p) for p in parts)


def ports_table(ports: Sequence[Port]) -> str:
    if not ports:
        return "_No open ports found._"
    rows = ["| Port | Service | Version |", "|---|---|---|"]
    for port in ports:
        rows.append(
            f"| {port.number}/{port.protocol} | {_md_cell(port.service_label)} "
            f"| {_md_cell(port.version_string) or '-'} |"
        )
    return "\n".join(rows)


def os_family(os_guess: str | None) -> str:
    """Map an nmap OS guess to the htb-writeups tag (Linux / Windows)."""
    guess = (os_guess or "").lower()
    if "windows" in guess:
        return "Windows"
    if "linux" in guess or "unix" in guess:
        return "Linux"
    return OS_PLACEHOLDER


# --------------------------------------------------------------------------- #
# Internals
# --------------------------------------------------------------------------- #
def _load_template() -> str:
    return (
        resources.files("htb_scaffolder")
        .joinpath("data")
        .joinpath("readme_template.md")
        .read_text(encoding="utf-8")
    )


def _main_host(run: NmapRun | None) -> Host | None:
    return run.hosts[0] if run and run.hosts else None


def _os_display(os_tag: str, os_guess: str | None) -> str:
    if os_tag == OS_PLACEHOLDER:
        return "<OS>"
    return f"{os_tag} _(guessed by nmap from \"{os_guess}\": verify)_"


def _scan_notes(notes: Sequence[str]) -> str:
    if not notes:
        return ""
    lines = [f"> **Warning:** {note}" for note in notes]
    return "\n" + "\n>\n".join(lines) + "\n"


def _hosts_section(host: Host | None, ip: str) -> str:
    if host is None or not host.domain_hints:
        return ""
    names = " ".join(host.domain_hints)
    return (
        "\nVirtual host(s) spotted in the scan. Add them to `/etc/hosts`:\n\n"
        f"```bash\necho '{ip} {names}' | sudo tee -a /etc/hosts\n```\n"
    )


def _scripts_section(host: Host | None) -> str:
    """NSE output in nmap's own ``|`` style, for ports that have any."""
    if host is None:
        return ""
    blocks: list[str] = []
    for port in host.open_ports:
        if not port.scripts:
            continue
        lines = [f"{port.number}/{port.protocol} {port.service_label}"]
        for script in port.scripts:
            first, *rest = script.output.splitlines() or [""]
            lines.append(f"| {script.id}: {first}".rstrip())
            lines.extend(f"|   {line.strip()}" for line in rest)
        blocks.append("\n".join(lines))
    if not blocks:
        return ""
    return "### Script output (`-sC`)\n\n```text\n" + "\n\n".join(blocks) + "\n```\n"


def _relative(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()  # always forward slashes in Markdown, also on Windows


def _relative_arg(arg: str, root: Path) -> str:
    candidate = Path(arg)
    if candidate.is_absolute():
        try:
            return candidate.relative_to(root).as_posix()
        except ValueError:
            return arg
    return arg


def _quote(part: str) -> str:
    """Shell-quote only what needs it, so typical nmap commands stay readable."""
    if part and all(c.isalnum() or c in "-_./:=,+@%" for c in part):
        return part
    return "'" + part.replace("'", "'\\''") + "'"


def _md_cell(text: str) -> str:
    """Escape characters that would break a Markdown table cell."""
    return text.replace("|", "\\|").replace("\n", " ")
