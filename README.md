# htb-scaffolder

Bootstrap a Hack The Box machine in one command: create the workspace, run a
two-phase nmap enumeration, parse the results and generate a working README,
ready to fill in, in the same format as my
[htb-writeups](https://github.com/SPROMbash/htb-writeups) repository.

```bash
htb-scaffolder --name Three --ip 10.129.0.10
```

```text
~/htb-notes/machines/three/
├── README.md              <- writeup skeleton with ports, versions and commands filled in
├── htb-scaffolder.log     <- full debug log, including the exact nmap commands
├── scans/
│   ├── allports.txt/.xml  <- phase 1: full TCP sweep (-p-)
│   ├── ports.txt          <- open ports, comma separated (22,80)
│   └── initial.txt/.xml   <- phase 2: -sCV only on the open ports
├── screenshots/
├── notes/
└── exploits/
```

> [!IMPORTANT]
> **Ethical scope.** This tool runs active network scans. Use it **only** against
> systems you are explicitly authorised to test: Hack The Box machines reached
> through the HTB VPN, or your own lab. Scanning third-party systems without
> permission is illegal in most countries. The tool warns you when the target is
> a public IP address, and it never uploads anything anywhere.

---

## Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Root, sudo and scan types](#root-sudo-and-scan-types)
- [The generated README](#the-generated-readme)
- [Configuration](#configuration)
- [Error handling and exit codes](#error-handling-and-exit-codes)
- [Development](#development)
- [Architecture](#architecture)
- [What this project demonstrates](#what-this-project-demonstrates)
- [License](#license)

## Features

- **Two-phase methodology by default:** a fast full TCP sweep
  (`nmap -Pn -p- --min-rate=1000`), then service/version detection and default
  scripts (`-sCV`) **only on the ports found open**. That is far faster than
  running `-sCV -p-` and gives the same information.
- **Configurable scan profiles** in YAML (`default`, `quick`, `udp`, or your own).
- **Parses nmap XML** into ports, services, versions and NSE script output; spots
  `*.htb` virtual hosts (e.g. from an `http-title` redirect) and prints the
  `/etc/hosts` line for you.
- **Writeup README generated** with front-matter compatible with htb-writeups
  (`title`, `tags`, `date`, `techniques`), the open ports table, the commands
  run, `<REDACTED>` markers and a pre-publication checklist.
- **`--dry-run`** shows the full plan (folders, exact nmap commands, files)
  without creating or running anything. It works even without nmap installed.
- **Robust error handling:** missing nmap, invalid IP, profile needing root,
  unreachable target, nmap failures and Ctrl+C all give a clear message and a
  specific exit code. Work is never left half-done silently.

## Requirements

The tool is developed anywhere, but it is meant to **run on a Linux attack box**
(Kali, Parrot...), where nmap and the HTB VPN live.

- Linux with **Python 3.10+**
- **nmap** (`sudo apt install nmap`, preinstalled on Kali/Parrot)
- An active **HTB VPN** connection (`sudo openvpn <your>.ovpn`, interface `tun0`)

## Installation

### With pipx (recommended for CLI tools)

[pipx](https://pipx.pypa.io/) installs the tool in its own isolated environment
and puts the `htb-scaffolder` command on your `PATH`:

```bash
sudo apt install pipx && pipx ensurepath
git clone https://github.com/SPROMbash/htb-scaffolder.git
pipx install ./htb-scaffolder
```

### With a virtual environment (for development)

```bash
git clone https://github.com/SPROMbash/htb-scaffolder.git
cd htb-scaffolder
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"      # editable install + test/lint tools
htb-scaffolder --help
```

## Usage

```bash
# See the plan first: nothing is created or executed
htb-scaffolder --name Three --ip 10.129.0.10 --dry-run

# Run it: creates ~/htb-notes/machines/three/
htb-scaffolder --name Three --ip 10.129.0.10

# Use another base folder (keep it outside any git repository)
htb-scaffolder -n Three -i 10.129.0.10 --output-dir ~/htb

# Faster single pass (top 1000 ports, -sCV)
htb-scaffolder -n Three -i 10.129.0.10 --profile quick

# Re-run over an existing workspace (overwrites README and scans)
htb-scaffolder -n Three -i 10.129.0.10 --force

# Debug output on the console
htb-scaffolder -n Three -i 10.129.0.10 -v
```

| Option | Description |
|---|---|
| `-n, --name` | Machine name (`Three`). The folder is the lowercase slug (`three`). |
| `-i, --ip` | Target IP address (IPv4 or IPv6). |
| `-p, --profile` | Scan profile from the config (default: `default`). |
| `-c, --config` | YAML config file (default: `~/.config/htb-scaffolder/config.yaml`). |
| `-o, --output-dir` | Base folder; the workspace is `<output-dir>/machines/<name>/`. |
| `--dry-run` | Show the plan; create and run nothing. |
| `-f, --force` | Overwrite an existing README and scans. |
| `-v, --verbose` | Debug messages on the console (the log file always has them). |
| `--version` | Show the version. |

While nmap runs you see its normal output live, and you can press **Enter** to
get nmap's progress line, exactly as when you run it by hand.

Example dry run:

```text
DRY RUN: nothing will be created or executed.

  Target      Three (10.129.0.10)
  Profile     default: Full TCP sweep, then -sCV only on the open ports.
  Privileges  not root: TCP connect scan (-sT)
  nmap        /usr/bin/nmap
  Workspace   /home/kali/htb-notes/machines/three

Commands:
  1. [discovery] nmap -sT -Pn -p- --min-rate=1000 -oN .../scans/allports.txt -oX .../scans/allports.xml 10.129.0.10
  2. [services] nmap -sT -Pn -sCV -p '<open-ports-from-previous-phase>' -oN .../scans/initial.txt -oX .../scans/initial.xml 10.129.0.10
     (skipped if the previous phases find no open ports)
```

## Root, sudo and scan types

nmap's default SYN scan (`-sS`) needs raw sockets, so it needs root.

- **Without root** (the normal case) the tool adds `-sT` (TCP connect scan)
  explicitly, so the logged command says what really runs. It is a bit slower
  and noisier, but needs no privileges. `-sC` and `-sV` work fine without root.
- **Profiles marked `requires_root: true`** (like `udp`, since `-sU` always needs
  root) are refused up front with a clear message.
- **Running with sudo:** root does not see the commands installed in your user's
  venv or `~/.local/bin`, so pass the full path:

  ```bash
  sudo "$(command -v htb-scaffolder)" -n Three -i 10.129.0.10 --profile udp
  ```

  When run through sudo, the tool hands the workspace back to your user at the
  end (using `SUDO_UID`/`SUDO_GID`), also after an error or Ctrl+C, so you
  never end up with a README you cannot edit.

## The generated README

`machines/<name>/README.md` is your **private working copy**. While you work it
can contain real data.

> **Where notes go.** By default workspaces are created under `~/htb-notes/`, outside
> any git repository, so real flags, hashes and IPs cannot end up in a commit by
> accident. If you change `output_dir` or pass `--output-dir`, keep it out of your
> repos too (this repo also ignores `machines/` and blocks it in its gitleaks config). It follows the htb-writeups skeleton:

- front-matter: `title`, `tags` (OS, difficulty, Starting Point/Retired), `date`,
  `techniques`. The OS tag is pre-filled from nmap's guess and marked "verify";
  the rest are placeholders. The front-matter is valid YAML (covered by tests).
- **Summary**, **Concepts & tools**, **1. Enumeration** (commands, open ports
  table, `/etc/hosts` hint, NSE output), **2. Foothold / Exploitation**,
  **3. Privilege Escalation**, **Flag** (location only), **Lessons learned**
  and a private **Working notes** section.
- `<REDACTED>` markers where secrets go (flags, hashes, passwords) and a
  checklist in an HTML comment for publishing: redact secrets, replace the real
  IP with `10.129.x.x`, only Starting Point or retired machines, delete the
  working notes.

Commands are shown with workspace-relative paths (`scans/initial.xml`), so your
local username and folder layout never appear in the text.

## Configuration

The bundled defaults are always loaded. Your own file is merged on top of them:
it only needs the keys you want to change, and profiles are merged **by name**
(adding a profile does not remove the built-in ones).

Lookup order: `--config <file>` → `$XDG_CONFIG_HOME/htb-scaffolder/config.yaml`
(usually `~/.config/htb-scaffolder/config.yaml`) → bundled defaults only.

```yaml
# ~/.config/htb-scaffolder/config.yaml
output_dir: ~/htb          # workspaces go to ~/htb/machines/<name>/
log_level: INFO
default_profile: default

profiles:
  web:
    description: Common web ports with version detection and http scripts
    requires_root: false
    phases:
      - name: web
        args: ["-Pn", "-sV", "-p", "80,443,8080,8443", "--script", "http-title,http-headers"]
        output: initial

  thorough:
    description: Full sweep, then aggressive scripts on the open ports
    phases:
      - name: discovery
        args: ["-Pn", "-p-", "--min-rate=1000"]
        output: allports
      - name: services
        args: ["-Pn", "-sCV", "--script", "vuln", "-p", "{ports}"]
        output: initial
```

Rules, all validated with error messages that say exactly where the problem is:

- `{ports}` is replaced by the open ports found by earlier phases. It cannot
  be used in the first phase, and a phase using it is skipped if nothing is open.
- Output flags (`-oN`, `-oX`, `-oA`, `-oG`) are not allowed in `args`: the tool
  decides where files go.
- Folder and output names only accept letters, digits, `.`, `-` and `_`, so a
  config value can never write outside the workspace.
- The YAML is read with `yaml.safe_load` (no arbitrary object construction).

The full default config, with comments, is in
[`src/htb_scaffolder/data/default_config.yaml`](src/htb_scaffolder/data/default_config.yaml).

## Error handling and exit codes

Every check that can fail runs **before** anything is created, so a bad
invocation never leaves an empty or half-built folder behind.

| Situation | Behaviour | Exit code |
|---|---|---|
| Success | Workspace, scans and README created | 0 |
| No open ports found | README still generated, with a visible warning to check the VPN/IP | 0 |
| Unexpected bug | Short message; details with `-v` and in the log file | 1 |
| Invalid IP / name / profile / config | Clear message, nothing created | 2 |
| nmap not installed | Install hint, nothing created | 3 |
| Profile needs root | Suggests the sudo command | 4 |
| nmap fails | Workspace and scans kept, no README; message with nmap's error | 5 |
| README already exists | Refused **before** scanning; use `--force` | 6 |
| Ctrl+C | nmap is stopped (no orphan process); a partial README marked `INCOMPLETE SCAN` keeps the data from completed phases | 130 |

The tool also warns when no VPN interface (`tun*`, `tap*`, `wg*`) is present and
when the target IP is public.

## Development

```bash
pytest                                         # 142 tests, < 3 s
pytest --cov=htb_scaffolder --cov-branch       # line + branch coverage (99%)
mypy                                           # strict static typing
mypy --platform linux                          # also check Linux-only code paths
ruff check src tests                           # lint
python -m build && twine check dist/*          # build and validate the package (no upload)
```

**The tests need neither nmap, nor network access, nor root.** `subprocess.Popen`
is replaced by a fake that copies realistic nmap XML fixtures to where nmap
would have written its output. The scanner, the real XML parser, the README
generator and the workspace code all run for real, so the suite exercises the
complete flow, including Ctrl+C in each phase, nmap failures, missing XML and
every exit code. A few smoke tests also run `python -m htb_scaffolder` as a
real subprocess.

## Architecture

```text
src/htb_scaffolder/
├── cli.py        Typer CLI: orchestration, dry-run plan, error -> exit code
├── config.py     YAML loading, merging and validation into frozen dataclasses
├── workspace.py  name/IP validation, folder layout, sudo ownership restore
├── scanner.py    nmap detection, privileges, command building, phased execution
├── parser.py     nmap XML -> NmapRun / Host / Port / Script dataclasses
├── report.py     README rendering (string.Template) and atomic write
├── log.py        console ([*] [!] [x]) + file logging
├── errors.py     exception hierarchy, each with its exit code
└── data/         default_config.yaml, readme_template.md
```

```text
cli ──> config ──> workspace ──> scanner ──(extract_ports)──> parser ──> report
                                    │
                                    └── nmap (subprocess, argv list, no shell)
```

The scanner does not import the parser: the CLI injects `parser.open_ports` as
the `extract_ports` function (dependency injection), which keeps the modules
decoupled and lets tests pass a fake.

## What this project demonstrates

- **Clean modular design:** single-responsibility modules, dependency injection,
  a typed exception hierarchy mapped to exit codes in one place.
- **Static typing end to end:** `mypy --strict`, checked for both Windows and
  Linux code paths, frozen dataclasses instead of loose dictionaries,
  PEP 561 `py.typed` marker.
- **Testing without external dependencies:** mocking `subprocess`, realistic
  fixtures, end-to-end CLI tests, real-subprocess smoke tests, 99% line and
  branch coverage.
- **Secure subprocess and input handling:** argv lists without `shell=True`,
  strict IP/name validation, path-traversal-proof folder names, `yaml.safe_load`,
  an XXE test on the XML parser, atomic file writes.
- **Operational robustness:** Ctrl+C handling without orphan processes, partial
  results preserved and clearly labelled, privilege detection, sudo ownership
  restore, checks before side effects.
- **Modern packaging:** `pyproject.toml` (PEP 621) with hatchling, `src/`
  layout, console entry point, single-source version, wheel verified in a
  clean virtual environment, PyPI-ready metadata (`twine check`).
- **Domain knowledge:** a real pentesting enumeration workflow (full sweep,
  then targeted `-sCV`), nmap XML internals, HTB conventions (`*.htb` vhosts,
  VPN, redaction before publishing).

## License

[MIT](LICENSE) © 2026 SpromBash
