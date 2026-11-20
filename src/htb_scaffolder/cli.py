"""Command-line interface.

This module only *orchestrates*: validate input, show the plan, create the
workspace, run the scanner, parse, render the README. Each step lives in its
own module. Every expected failure is a ``ScaffolderError`` turned here into a
clear message and a specific exit code (no tracebacks for foreseeable errors).

Ethical scope: use this tool only against machines you are authorised to test
(Hack The Box lab machines over the HTB VPN, your own lab...).
"""

from __future__ import annotations

import shlex
import sys
from dataclasses import replace
from pathlib import Path
from typing import Annotated

import typer

from htb_scaffolder import __version__, parser, report, scanner
from htb_scaffolder.config import Config, ScanProfile, load_config
from htb_scaffolder.errors import (
    NmapNotFoundError,
    PrivilegeError,
    ScaffolderError,
    ScanError,
    ScanInterruptedError,
)
from htb_scaffolder.log import add_file_handler, get_logger, setup_logging
from htb_scaffolder.workspace import (
    Target,
    Workspace,
    create_workspace,
    ensure_writable,
    make_target,
    plan_workspace,
    restore_sudo_owner,
)

log = get_logger(__name__)

app = typer.Typer(
    help=(
        "Bootstrap a Hack The Box machine: workspace folders, two-phase nmap "
        "enumeration and a ready-to-fill writeup README.\n\n"
        "Only scan machines you are authorised to test."
    ),
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"htb-scaffolder {__version__}")
        raise typer.Exit()


@app.command()
def main(
    name: Annotated[str, typer.Option("--name", "-n", help="Machine name, e.g. Three.")],
    ip: Annotated[str, typer.Option("--ip", "-i", help="Target IP, e.g. 10.129.12.34.")],
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile", "-p", help="Scan profile from the config (default: default_profile)."
        ),
    ] = None,
    config_path: Annotated[
        Path | None,
        typer.Option(
            "--config", "-c", help="YAML config (default: ~/.config/htb-scaffolder/config.yaml)."
        ),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option("--output-dir", "-o", help="Base folder; overrides output_dir from config."),
    ] = None,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show the plan; create and run nothing.")
    ] = False,
    force: Annotated[
        bool, typer.Option("--force", "-f", help="Overwrite an existing README and scans.")
    ] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Debug output on the console.")
    ] = False,
    version: Annotated[
        bool | None,
        typer.Option(
            "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
        ),
    ] = None,
) -> None:
    """Create machines/<name>/, run nmap and generate machines/<name>/README.md.

    Only scan machines you are authorised to test (HTB machines over the HTB VPN,
    your own lab).
    """
    setup_logging("DEBUG" if verbose else "INFO")
    try:
        run(
            name=name,
            ip=ip,
            profile_name=profile,
            config_path=config_path,
            output_dir=output_dir,
            dry_run=dry_run,
            force=force,
            verbose=verbose,
        )
    except ScaffolderError as exc:
        log.error("%s", exc)
        raise typer.Exit(exc.exit_code) from None
    except KeyboardInterrupt:
        log.error("Interrupted by user.")
        raise typer.Exit(ScanInterruptedError.exit_code) from None
    except Exception as exc:  # unexpected bug: short message, details in the log file
        log.debug("Unexpected error", exc_info=True)
        log.error("Unexpected error: %s: %s (re-run with -v for details)", type(exc).__name__, exc)
        raise typer.Exit(1) from None


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
def run(
    *,
    name: str,
    ip: str,
    profile_name: str | None,
    config_path: Path | None,
    output_dir: Path | None,
    dry_run: bool,
    force: bool,
    verbose: bool,
) -> None:
    cfg = load_config(config_path)
    if output_dir is not None:
        cfg = replace(cfg, output_dir=output_dir.expanduser())
    setup_logging("DEBUG" if verbose else cfg.log_level)
    log.debug("Config loaded from: %s", ", ".join(cfg.sources))

    target = make_target(name, ip)  # validates name and IP before anything else
    profile = cfg.get_profile(profile_name)
    workspace = plan_workspace(cfg, target)
    root = scanner.is_root()

    _preflight_warnings(target)

    if dry_run:
        _print_plan(cfg, target, profile, workspace, root=root, force=force)
        return

    nmap = scanner.find_nmap(cfg.nmap_path)
    scanner.check_privileges(profile, root)
    ensure_writable(workspace, force=force)

    created = create_workspace(workspace)
    try:
        add_file_handler(workspace.log_file)
        log.debug("htb-scaffolder %s | argv: %s", __version__, shlex.join(sys.argv))
        log.info("Workspace: %s", workspace.root)
        if not root:
            log.info("Not running as root: using TCP connect scan (-sT).")
        _scan_and_report(target, profile, workspace, nmap=nmap, root=root)
    finally:
        # Also on errors / Ctrl+C: whatever was created must stay usable.
        if restore_sudo_owner(workspace, created):
            log.debug("Ownership of %s restored to the sudo user", workspace.root)


def _scan_and_report(
    target: Target, profile: ScanProfile, workspace: Workspace, *, nmap: str, root: bool
) -> None:
    try:
        result = scanner.run_scan(
            profile, target.ip, workspace.scans,
            nmap=nmap, root=root, extract_ports=parser.open_ports,
        )
    except ScanInterruptedError as exc:
        _write_partial_readme(target, profile, workspace, exc)
        raise
    except ScanError:
        log.warning(
            "Workspace kept at %s; no README was generated. Fix the problem and re-run.",
            workspace.root,
        )
        raise

    notes: list[str] = []
    if not result.open_ports:
        msg = (
            "No open ports were found. The target may be down or unreachable: "
            "check the HTB VPN (tun0), that the machine is spawned, and the IP."
        )
        log.warning(msg)
        notes.append(msg)
    skipped = [p.name for p in result.phases if p.status == "skipped"]
    if skipped:
        notes.append(f"Skipped phase(s): {', '.join(skipped)} (no open ports to scan).")

    run_data = parser.parse_nmap_xml(result.final_xml) if result.final_xml else None
    files = [f for p in result.completed for f in (p.txt_path, p.xml_path)]
    if result.ports_file:
        files.append(result.ports_file)

    data = report.ReportData(
        target=target,
        profile=profile.name,
        run=run_data,
        commands=[p.command for p in result.completed],
        scan_files=files,
        notes=notes,
    )
    readme = report.write_readme(workspace.readme, report.render_readme(data, workspace.root))
    _print_summary(run_data, readme, workspace)


def _write_partial_readme(
    target: Target, profile: ScanProfile, workspace: Workspace, exc: ScanInterruptedError
) -> None:
    """After Ctrl+C: keep what finished and say clearly what did not."""
    run_data = None
    if exc.completed_xml is not None:
        try:
            run_data = parser.parse_nmap_xml(exc.completed_xml)
        except ScanError as parse_exc:
            log.warning("Could not read completed scan %s: %s", exc.completed_xml, parse_exc)

    done = ", ".join(exc.completed_phases) or "none"
    partial = ", ".join(p.name for p in exc.partial_files)
    note = (
        f"INCOMPLETE SCAN: interrupted with Ctrl+C. Completed phases: {done}. "
        f"Incomplete files: {partial}. Re-run with --force for a full scan."
    )
    data = report.ReportData(
        target=target,
        profile=profile.name,
        run=run_data,
        commands=[],
        scan_files=[exc.completed_xml] if exc.completed_xml else [],
        notes=[note],
    )
    readme = report.write_readme(workspace.readme, report.render_readme(data, workspace.root))
    log.warning("Completed phases: %s. Incomplete files: %s", done, partial)
    log.warning("Partial README written to %s (marked as INCOMPLETE).", readme)


# --------------------------------------------------------------------------- #
# Console output
# --------------------------------------------------------------------------- #
def _preflight_warnings(target: Target) -> None:
    if not target.is_private:
        log.warning(
            "%s is a public IP address. HTB targets are 10.10.x.x / 10.129.x.x. "
            "Only scan systems you are explicitly authorised to test.",
            target.ip,
        )
    if sys.platform.startswith("linux") and not scanner.vpn_interfaces():
        log.warning("No VPN interface (tun*/wg*) found. Is the HTB VPN connected?")


def _print_plan(
    cfg: Config,
    target: Target,
    profile: ScanProfile,
    workspace: Workspace,
    *,
    root: bool,
    force: bool,
) -> None:
    echo = typer.echo
    try:
        nmap = scanner.find_nmap(cfg.nmap_path)
        nmap_status = nmap
    except NmapNotFoundError:
        nmap = cfg.nmap_path
        nmap_status = f"NOT FOUND ('{cfg.nmap_path}'): install it before a real run"
    try:
        scanner.check_privileges(profile, root)
        privileges = "root (SYN scan)" if root else "not root: TCP connect scan (-sT)"
    except PrivilegeError:
        privileges = "NOT ROOT, but this profile requires root: a real run would stop"

    echo("DRY RUN: nothing will be created or executed.\n")
    echo(f"  Target      {target.name} ({target.ip})")
    echo(f"  Profile     {profile.name}: {profile.description}")
    echo(f"  Privileges  {privileges}")
    echo(f"  nmap        {nmap_status}")
    echo(f"  Workspace   {workspace.root}")

    def rel(path: Path) -> str:
        """Path relative to the workspace (already printed in full above)."""
        return (Path(workspace.root.name) / path.relative_to(workspace.root)).as_posix()

    echo("\nFolders:")
    for directory in workspace.directories:
        mark = "exists" if directory.exists() else "create"
        echo(f"  [{mark}] {rel(directory)}/")

    echo("\nCommands:")
    commands = scanner.plan_scan(profile, nmap, target.ip, workspace.scans, root=root)
    for index, (phase, cmd) in enumerate(zip(profile.phases, commands, strict=True), start=1):
        echo(f"  {index}. [{phase.name}] {shlex.join(cmd)}")
        if phase.needs_ports:
            echo("     (skipped if the previous phases find no open ports)")

    echo("\nFiles:")
    for phase in profile.phases:
        txt, xml = scanner.output_paths(workspace.scans, phase)
        echo(f"  {rel(txt)}\n  {rel(xml)}")
    echo(f"  {rel(workspace.scans / scanner.PORTS_FILE)}")
    echo(f"  {rel(workspace.log_file)}")
    if workspace.readme.exists() and not force:
        echo(f"  {rel(workspace.readme)}  <- EXISTS: a real run would stop (use --force)")
    else:
        echo(f"  {rel(workspace.readme)}")


def _print_summary(run_data: parser.NmapRun | None, readme: Path, workspace: Workspace) -> None:
    host = run_data.hosts[0] if run_data and run_data.hosts else None
    if host and host.open_ports:
        log.info("Open ports:")
        for port in host.open_ports:
            version = f"  {port.version_string}" if port.version_string else ""
            log.info("  %s/%s  %s%s", port.number, port.protocol, port.service_label, version)
        if host.domain_hints:
            log.info("Add to /etc/hosts: %s %s", host.address, " ".join(host.domain_hints))
    log.info("README: %s", readme)
    log.info("Log:    %s", workspace.log_file)
    log.info("Done. Remember: this README is your PRIVATE copy; redact before publishing.")
