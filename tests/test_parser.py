"""Tests for the nmap XML parser, using realistic fixture files."""

from __future__ import annotations

from pathlib import Path

import pytest

from htb_scaffolder.errors import NmapParseError, ScanError
from htb_scaffolder.parser import Port, open_ports, parse_nmap_xml


def write(tmp_path: Path, xml: str) -> Path:
    path = tmp_path / "scan.xml"
    path.write_text(xml, encoding="utf-8")
    return path


# --------------------------------------------------------------------------- #
# Discovery phase (-p-)
# --------------------------------------------------------------------------- #
def test_discovery_open_ports_excludes_filtered(fixtures_dir: Path) -> None:
    # 8080 is "filtered" in the fixture: it must not end up in ports.txt
    assert open_ports(fixtures_dir / "allports.xml") == [22, 80]


def test_run_metadata(fixtures_dir: Path) -> None:
    run = parse_nmap_xml(fixtures_dir / "allports.xml")

    assert run.version == "7.94SVN"
    assert run.args.startswith("nmap -sT -Pn -p- --min-rate=1000")  # &#45; decoded
    assert run.start == "Thu Nov 20 10:00:00 2026"
    assert "scanned in 61.02 seconds" in run.summary
    (host,) = run.hosts
    assert host.address == "10.129.0.10"
    assert host.status == "up"
    assert len(host.ports) == 3 and len(host.open_ports) == 2


# --------------------------------------------------------------------------- #
# Service phase (-sCV)
# --------------------------------------------------------------------------- #
def test_service_details(fixtures_dir: Path) -> None:
    (host,) = parse_nmap_xml(fixtures_dir / "services.xml").hosts
    ssh, http = host.open_ports

    assert (ssh.number, ssh.protocol, ssh.service) == (22, "tcp", "ssh")
    assert ssh.version_string == (
        "OpenSSH 7.6p1 Ubuntu 4ubuntu0.7 (Ubuntu Linux; protocol 2.0)"
    )
    assert http.version_string == "Apache httpd 2.4.29 ((Ubuntu))"  # nmap's own parens kept


def test_scripts_are_parsed_and_multiline_kept(fixtures_dir: Path) -> None:
    (host,) = parse_nmap_xml(fixtures_dir / "services.xml").hosts
    ssh, http = host.open_ports

    (hostkey,) = ssh.scripts
    assert hostkey.id == "ssh-hostkey"
    assert hostkey.output.count("\n") == 2  # &#xa; decoded, leading newline stripped
    assert [s.id for s in http.scripts] == ["http-title", "http-server-header"]


def test_os_guess_from_service_ostype(fixtures_dir: Path) -> None:
    (host,) = parse_nmap_xml(fixtures_dir / "services.xml").hosts
    assert host.os_guess == "Linux"


def test_domain_hints_from_redirect(fixtures_dir: Path) -> None:
    (host,) = parse_nmap_xml(fixtures_dir / "services.xml").hosts
    assert host.domain_hints == ("thetoppers.htb",)


def test_os_match_from_dash_o_wins(tmp_path: Path) -> None:
    xml = write(
        tmp_path,
        """<nmaprun><host><status state="up"/><address addr="10.129.0.5" addrtype="ipv4"/>
        <hostnames><hostname name="DC01.Corp.htb" type="PTR"/></hostnames>
        <ports><port protocol="tcp" portid="445"><state state="open"/>
          <service name="microsoft-ds" ostype="Linux"/></port></ports>
        <os><osmatch name="Microsoft Windows Server 2019" accuracy="96"/>
            <osmatch name="Microsoft Windows 10 1709" accuracy="91"/></os>
        </host></nmaprun>""",
    )
    (host,) = parse_nmap_xml(xml).hosts
    assert host.os_guess == "Microsoft Windows Server 2019"
    assert host.domain_hints == ("dc01.corp.htb",)


def test_ip_preferred_over_mac(tmp_path: Path) -> None:
    xml = write(
        tmp_path,
        """<nmaprun><host><status state="up"/>
        <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
        <address addr="192.168.1.20" addrtype="ipv4"/></host></nmaprun>""",
    )
    assert parse_nmap_xml(xml).hosts[0].address == "192.168.1.20"


# --------------------------------------------------------------------------- #
# Port helpers
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize(
    ("port", "label", "version"),
    [
        (Port(443, "tcp", "open", "http", "nginx", "1.18.0", tunnel="ssl"), "ssl/http",
         "nginx 1.18.0"),
        (Port(9999, "tcp", "open"), "unknown", ""),
        (Port(21, "tcp", "open", "ftp", extrainfo="Anonymous"), "ftp", "(Anonymous)"),
    ],
)
def test_port_labels(port: Port, label: str, version: str) -> None:
    assert port.service_label == label
    assert port.version_string == version


# --------------------------------------------------------------------------- #
# Empty and broken input
# --------------------------------------------------------------------------- #
def test_no_open_ports(fixtures_dir: Path) -> None:
    run = parse_nmap_xml(fixtures_dir / "noports.xml")
    assert open_ports(fixtures_dir / "noports.xml") == []
    assert run.hosts[0].os_guess is None
    assert run.hosts[0].domain_hints == ()


def test_truncated_xml_explains_interruption(fixtures_dir: Path) -> None:
    with pytest.raises(NmapParseError, match="interrupted"):
        parse_nmap_xml(fixtures_dir / "truncated.xml")


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match="not found"):
        parse_nmap_xml(tmp_path / "nope.xml")


def test_not_nmap_xml(tmp_path: Path) -> None:
    with pytest.raises(NmapParseError, match="not nmap XML"):
        parse_nmap_xml(write(tmp_path, "<html><body/></html>"))


def test_bad_port_number(tmp_path: Path) -> None:
    xml = write(tmp_path, '<nmaprun><host><ports><port portid="abc"/></ports></host></nmaprun>')
    with pytest.raises(NmapParseError, match="Invalid port"):
        parse_nmap_xml(xml)


def test_parse_error_is_a_scan_error() -> None:
    # The CLI handles ScanError (and therefore parse errors) in one place.
    assert issubclass(NmapParseError, ScanError)


def test_external_entities_are_not_resolved(tmp_path: Path) -> None:
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP-SECRET", encoding="utf-8")
    xml = write(
        tmp_path,
        f"""<?xml version="1.0"?>
<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///{secret.as_posix()}">]>
<nmaprun args="&xxe;"></nmaprun>""",
    )
    # ElementTree refuses the external entity instead of reading the file.
    with pytest.raises(NmapParseError):
        parse_nmap_xml(xml)
