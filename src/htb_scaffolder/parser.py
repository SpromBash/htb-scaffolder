"""Parse nmap XML output (``-oX``) into typed objects.

Why the XML and not the normal text output? The text format is meant for
humans and changes between nmap versions; the XML has a stable schema with
every field (service, product, version, script output) in its own attribute.

Security note: we use the standard library ``xml.etree.ElementTree``. It does
not resolve external entities (no XXE) and, with the expat version bundled in
Python >= 3.10, it is protected against entity-expansion bombs. The files are
also produced by our own nmap run, not by a third party, so ``defusedxml`` is
not needed as an extra dependency.

Relevant shape of an nmap XML file::

    <nmaprun args="nmap ..." version="7.94" startstr="...">
      <host>
        <status state="up"/>
        <address addr="10.129.1.2" addrtype="ipv4"/>
        <hostnames><hostname name="box.htb" type="user"/></hostnames>
        <ports>
          <extraports state="closed" count="65533"/>
          <port protocol="tcp" portid="22">
            <state state="open"/>
            <service name="ssh" product="OpenSSH" version="7.6p1" ostype="Linux"/>
            <script id="ssh-hostkey" output="..."/>
          </port>
        </ports>
        <os><osmatch name="Linux 4.15" accuracy="95"/></os>
      </host>
      <runstats><finished summary="..."/></runstats>
    </nmaprun>
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from htb_scaffolder.errors import NmapParseError

# Hostnames ending in .htb that show up in script output, e.g.
# "http-title: Did not follow redirect to http://unika.htb/"
_HTB_DOMAIN = re.compile(r"\b((?:[a-z0-9-]+\.)+htb)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Script:
    id: str
    output: str


@dataclass(frozen=True)
class Port:
    number: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""  # "ssl" for e.g. https detected through TLS
    ostype: str = ""
    scripts: tuple[Script, ...] = ()

    @property
    def is_open(self) -> bool:
        return self.state == "open"

    @property
    def service_label(self) -> str:
        """``ssl/http`` style name, as nmap prints it."""
        name = self.service or "unknown"
        return f"{self.tunnel}/{name}" if self.tunnel else name

    @property
    def version_string(self) -> str:
        """``Apache httpd 2.4.29 (Ubuntu)`` style banner, or ``""``."""
        text = " ".join(part for part in (self.product, self.version) if part)
        if self.extrainfo:
            text = f"{text} ({self.extrainfo})" if text else f"({self.extrainfo})"
        return text


@dataclass(frozen=True)
class Host:
    address: str
    status: str
    hostnames: tuple[str, ...] = ()
    ports: tuple[Port, ...] = ()
    os_matches: tuple[str, ...] = ()  # from -O, best first

    @property
    def open_ports(self) -> tuple[Port, ...]:
        return tuple(p for p in self.ports if p.is_open)

    @property
    def os_guess(self) -> str | None:
        """Best OS hint: -O match if any, else the most common service ostype."""
        if self.os_matches:
            return self.os_matches[0]
        ostypes = Counter(p.ostype for p in self.open_ports if p.ostype)
        return ostypes.most_common(1)[0][0] if ostypes else None

    @property
    def domain_hints(self) -> tuple[str, ...]:
        """``*.htb`` names seen in hostnames or script output (for /etc/hosts)."""
        found: dict[str, None] = {}
        for name in self.hostnames:
            if name.lower().endswith(".htb"):
                found[name.lower()] = None
        for port in self.ports:
            for script in port.scripts:
                for match in _HTB_DOMAIN.findall(script.output):
                    found[match.lower()] = None
        return tuple(found)


@dataclass(frozen=True)
class NmapRun:
    args: str
    version: str
    start: str
    summary: str
    hosts: tuple[Host, ...]

    @property
    def open_ports(self) -> tuple[Port, ...]:
        return tuple(p for h in self.hosts for p in h.open_ports)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def parse_nmap_xml(path: Path) -> NmapRun:
    """Parse an nmap ``-oX`` file.

    Raises:
        NmapParseError: missing file, truncated XML (e.g. interrupted scan) or
            a file that is not nmap output.
    """
    if not path.is_file():
        raise NmapParseError(f"nmap XML not found: {path}")
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise NmapParseError(
            f"{path.name} is not valid XML ({exc}). It is probably incomplete: "
            "was the scan interrupted?"
        ) from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"{path.name} is not nmap XML output (root <{root.tag}>)")

    finished = root.find("runstats/finished")
    return NmapRun(
        args=root.get("args", ""),
        version=root.get("version", ""),
        start=root.get("startstr", ""),
        summary=finished.get("summary", "") if finished is not None else "",
        hosts=tuple(_parse_host(h) for h in root.findall("host")),
    )


def open_ports(path: Path) -> list[int]:
    """Sorted open port numbers in ``path``.

    This is the ``extract_ports`` function the CLI injects into the scanner.
    """
    run = parse_nmap_xml(path)
    return sorted({p.number for p in run.open_ports})


# --------------------------------------------------------------------------- #
# Internals
# --------------------------------------------------------------------------- #
def _parse_host(elem: ET.Element) -> Host:
    status = elem.find("status")
    address = _first_address(elem)
    hostnames = tuple(
        name for h in elem.findall("hostnames/hostname") if (name := h.get("name"))
    )
    ports = tuple(_parse_port(p) for p in elem.findall("ports/port"))
    os_matches = tuple(
        name for m in elem.findall("os/osmatch") if (name := m.get("name"))
    )
    return Host(
        address=address,
        status=status.get("state", "unknown") if status is not None else "unknown",
        hostnames=hostnames,
        ports=ports,
        os_matches=os_matches,
    )


def _first_address(elem: ET.Element) -> str:
    # Prefer the IP over the MAC address (nmap lists both on local networks).
    for addr in elem.findall("address"):
        if addr.get("addrtype") in ("ipv4", "ipv6"):
            return addr.get("addr", "")
    first = elem.find("address")
    return first.get("addr", "") if first is not None else ""


def _parse_port(elem: ET.Element) -> Port:
    portid = elem.get("portid", "")
    try:
        number = int(portid)
    except ValueError:
        raise NmapParseError(f"Invalid port number in nmap XML: {portid!r}") from None

    state = elem.find("state")
    service = elem.find("service")
    svc = service.attrib if service is not None else {}
    return Port(
        number=number,
        protocol=elem.get("protocol", "tcp"),
        state=state.get("state", "unknown") if state is not None else "unknown",
        service=svc.get("name", ""),
        product=svc.get("product", ""),
        version=svc.get("version", ""),
        extrainfo=svc.get("extrainfo", ""),
        tunnel=svc.get("tunnel", ""),
        ostype=svc.get("ostype", ""),
        scripts=tuple(
            Script(id=s.get("id", ""), output=s.get("output", "").strip())
            for s in elem.findall("script")
        ),
    )
