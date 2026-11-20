"""Build and run the nmap commands of a scan profile.

Design notes:

* Commands are argument **lists** passed to ``subprocess`` without a shell, so
  nothing the user types (name, IP) can ever be interpreted as shell syntax.
* nmap's stdout and stdin are inherited: you see its normal output live and can
  press <Enter> during a long scan to get nmap's progress line, as usual.
  Only stderr is captured, to diagnose errors.
* The scanner does not import the parser. ``run_scan`` receives an
  ``extract_ports`` function instead (dependency injection): modules stay
  decoupled and tests can pass a fake.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from htb_scaffolder.config import PORTS_PLACEHOLDER, ScanPhase, ScanProfile
from htb_scaffolder.errors import (
    NmapNotFoundError,
    PrivilegeError,
    ScanError,
    ScanInterruptedError,
)
from htb_scaffolder.log import get_logger

log = get_logger(__name__)

PORTS_FILE = "ports.txt"
DRY_RUN_PORTS = "<open-ports-from-previous-phase>"
SYS_CLASS_NET = Path("/sys/class/net")

# An explicit nmap scan type (-sS, -sT, -sU...). Note -sC/-sV/-sCV are NOT scan
# types (scripts / version detection), so they must not match.
_SCAN_TYPE = re.compile(r"^-s[SATWMNFXUYZO]")
_ROOT_MARKER = "requires root privileges"

PortExtractor = Callable[[Path], Sequence[int]]
PhaseStatus = Literal["completed", "skipped"]


@dataclass(frozen=True)
class PhaseResult:
    name: str
    status: PhaseStatus
    command: tuple[str, ...]
    txt_path: Path
    xml_path: Path
    duration: float = 0.0
    open_ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class ScanResult:
    profile: str
    phases: tuple[PhaseResult, ...]
    open_ports: tuple[int, ...]
    ports_file: Path | None

    @property
    def completed(self) -> tuple[PhaseResult, ...]:
        return tuple(p for p in self.phases if p.status == "completed")

    @property
    def final_xml(self) -> Path | None:
        """XML of the last completed phase: the most detailed results."""
        done = self.completed
        return done[-1].xml_path if done else None


# --------------------------------------------------------------------------- #
# Environment checks
# --------------------------------------------------------------------------- #
def find_nmap(nmap_path: str) -> str:
    """Return the full path of nmap or raise :class:`NmapNotFoundError`."""
    found = shutil.which(nmap_path)
    if found is None:
        raise NmapNotFoundError(
            f"nmap not found ('{nmap_path}'). Install it (e.g. 'sudo apt install nmap') "
            "or set 'nmap_path' in the config."
        )
    return found


def is_root() -> bool:
    """True when running as root (always False on Windows)."""
    if sys.platform == "win32":
        return False
    return os.geteuid() == 0


def check_privileges(profile: ScanProfile, root: bool) -> None:
    if profile.requires_root and not root:
        raise PrivilegeError(
            f"Profile '{profile.name}' requires root (raw-socket scans such as -sU). "
            'Re-run with: sudo "$(command -v htb-scaffolder)" ...'
        )


def vpn_interfaces(sys_class_net: Path = SYS_CLASS_NET) -> list[str]:
    """Names of VPN-looking interfaces (tun*, tap*, wg*) on Linux."""
    if not sys_class_net.is_dir():
        return []
    return sorted(
        p.name for p in sys_class_net.iterdir() if p.name.startswith(("tun", "tap", "wg"))
    )


# --------------------------------------------------------------------------- #
# Command building
# --------------------------------------------------------------------------- #
def effective_args(phase: ScanPhase, root: bool) -> list[str]:
    """Phase arguments adapted to our privileges.

    Without root nmap cannot do a SYN scan (raw sockets). It silently falls back
    to a connect scan; we add ``-sT`` explicitly so the command is honest about
    what really runs.
    """
    args = list(phase.args)
    if not root and not any(_SCAN_TYPE.match(a) for a in args):
        args.insert(0, "-sT")
    return args


def output_paths(scans_dir: Path, phase: ScanPhase) -> tuple[Path, Path]:
    return scans_dir / f"{phase.output}.txt", scans_dir / f"{phase.output}.xml"


def build_command(
    nmap: str,
    phase: ScanPhase,
    ip: str,
    scans_dir: Path,
    *,
    root: bool,
    ports: Sequence[int] | None,
) -> list[str]:
    """Full argv for one phase. ``ports=None`` renders a dry-run placeholder."""
    port_str = DRY_RUN_PORTS if ports is None else ",".join(str(p) for p in ports)
    args = [a.replace(PORTS_PLACEHOLDER, port_str) for a in effective_args(phase, root)]
    txt, xml = output_paths(scans_dir, phase)
    return [nmap, *args, "-oN", str(txt), "-oX", str(xml), ip]


def plan_scan(
    profile: ScanProfile, nmap: str, ip: str, scans_dir: Path, *, root: bool
) -> list[list[str]]:
    """The commands a run would execute (for --dry-run)."""
    return [
        build_command(nmap, phase, ip, scans_dir, root=root, ports=None)
        for phase in profile.phases
    ]


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #
def run_scan(
    profile: ScanProfile,
    ip: str,
    scans_dir: Path,
    *,
    nmap: str,
    root: bool,
    extract_ports: PortExtractor,
) -> ScanResult:
    """Run every phase in order and write ``scans/ports.txt``.

    Raises:
        ScanInterruptedError: Ctrl+C; carries what was completed.
        PrivilegeError: nmap refused because it needs root.
        ScanError: nmap failed or wrote no XML.
    """
    scans_dir.mkdir(parents=True, exist_ok=True)
    found: set[int] = set()
    results: list[PhaseResult] = []
    ports_file: Path | None = None
    total = len(profile.phases)

    for index, phase in enumerate(profile.phases, start=1):
        txt, xml = output_paths(scans_dir, phase)

        if phase.needs_ports and not found:
            log.warning(
                "Skipping phase %d/%d '%s': earlier phases found no open ports",
                index, total, phase.name,
            )
            results.append(PhaseResult(phase.name, "skipped", (), txt, xml))
            continue

        cmd = build_command(nmap, phase, ip, scans_dir, root=root, ports=sorted(found))
        log.info("Phase %d/%d '%s': %s", index, total, phase.name, shlex.join(cmd))

        start = time.monotonic()
        try:
            returncode, stderr = _execute(cmd)
        except KeyboardInterrupt:
            done = [r for r in results if r.status == "completed"]
            raise ScanInterruptedError(
                f"Scan interrupted during phase '{phase.name}'. "
                f"Incomplete files (do not trust them): {txt.name}, {xml.name}",
                completed_phases=tuple(r.name for r in done),
                completed_xml=done[-1].xml_path if done else None,
                partial_files=(txt, xml),
            ) from None
        duration = time.monotonic() - start

        _check_result(phase, returncode, stderr)
        if not xml.is_file():
            raise ScanError(f"nmap finished phase '{phase.name}' but did not write {xml}")

        ports = tuple(sorted(set(extract_ports(xml))))
        if not phase.needs_ports:  # discovery-type phase: feeds {ports}
            found.update(ports)
            ports_file = _write_ports_file(scans_dir, found)

        log.info(
            "Phase '%s' finished in %.0fs: %d open port(s)%s",
            phase.name, duration, len(ports),
            f" -> {','.join(map(str, ports))}" if ports else "",
        )
        results.append(
            PhaseResult(phase.name, "completed", tuple(cmd), txt, xml, duration, ports)
        )

    return ScanResult(
        profile=profile.name,
        phases=tuple(results),
        open_ports=tuple(sorted(found)),
        ports_file=ports_file,
    )


def _execute(cmd: list[str]) -> tuple[int, str]:
    """Run nmap; stdout/stdin inherited, stderr captured. Returns (code, stderr)."""
    proc = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
    try:
        _, stderr = proc.communicate()
    except KeyboardInterrupt:
        # In a terminal nmap already received SIGINT too; make sure it is gone
        # so no orphan keeps scanning in the background.
        _stop(proc)
        raise
    return proc.returncode, stderr or ""


def _stop(proc: subprocess.Popen[str]) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _check_result(phase: ScanPhase, returncode: int, stderr: str) -> None:
    text = stderr.strip()
    if returncode == 0:
        if text:
            log.warning("nmap reported (phase '%s'): %s", phase.name, text)
        return
    if _ROOT_MARKER in text:
        raise PrivilegeError(
            f"Phase '{phase.name}' needs root. nmap said: {text.splitlines()[0]} "
            'Re-run with sudo "$(command -v htb-scaffolder)" or remove root-only '
            "options (-sS, -sU, -O) from the profile."
        )
    tail = "\n".join(text.splitlines()[-5:]) or "(no error output)"
    raise ScanError(f"nmap failed in phase '{phase.name}' (exit code {returncode}):\n{tail}")


def _write_ports_file(scans_dir: Path, ports: set[int]) -> Path:
    path = scans_dir / PORTS_FILE
    path.write_text(",".join(str(p) for p in sorted(ports)) + "\n", encoding="utf-8")
    return path
