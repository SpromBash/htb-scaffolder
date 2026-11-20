# CLAUDE.md — htb-scaffolder

Instrucciones permanentes para Claude Code al trabajar en este repositorio.

## Qué es este repo
`htb-scaffolder`: herramienta de línea de comandos en Python que arranca el
trabajo sobre una máquina de Hack The Box: crea `machines/<nombre>/`, lanza la
enumeración inicial con nmap en dos fases, parsea el XML y genera un README de
trabajo compatible con el repo `htb-writeups`.

**Se desarrolla en Windows, pero se ejecuta en Linux** (Kali/Parrot), donde
están nmap y la VPN de HTB. Ten en cuenta las dos plataformas en todo el código
(rutas, `os.geteuid`, permisos, sudo).

## Ámbito ético (innegociable)
- La herramienta es solo para sistemas con autorización explícita: máquinas de
  HTB por su VPN o un laboratorio propio. No añadas funciones pensadas para
  escanear objetivos de terceros, evadir detección ni ocultar actividad.
- Mantén los avisos existentes: IP pública, `--help` y README del proyecto.
- La herramienta **nunca sube nada** a ningún sitio. No añadas subida a GitHub,
  telemetría ni llamadas de red que no sean el propio nmap.
- Nada de datos reales en el repo: ni IPs reales de máquinas, ni flags, hashes o
  contraseñas. En ejemplos y fixtures usa IPs ficticias (`10.129.0.10`) o
  `<REDACTED>`. `machines/` está en `.gitignore` por eso.

## Git (innegociable)
- **Nunca** hagas `push`, crees el repo en GitHub ni cambies su visibilidad sin
  mi OK expreso. Tampoco hagas commit sin que te lo pida.
- Commits **sin** `Co-Authored-By` ni ninguna mención a Claude o a una IA, ni
  en commits, ni en PRs, ni en archivos.
- Mensajes de commit claros y en imperativo (`Add UDP profile`, `Fix ports.txt
  for empty scans`).
- Antes de cada commit, enséñame `git status` y `git diff`.

## Forma de trabajar
- Cambios **pequeños, verificables y reversibles**. Antes de un cambio grande,
  explícame qué vas a tocar y por qué, y espera mi OK.
- Explícame qué haces y por qué, y qué comandos usas: quiero aprender.
- No afirmes que algo funciona sin haberlo comprobado. Si no se puede comprobar
  aquí (por ejemplo, un escaneo real con nmap), dilo claramente.

## Comandos (en Windows, desde la raíz del repo)
```powershell
py -3.12 -m venv .venv                          # una sola vez
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pytest.exe -q                   # tests
.\.venv\Scripts\pytest.exe --cov=htb_scaffolder --cov-branch --cov-report=term-missing
.\.venv\Scripts\mypy.exe                        # tipado estricto
.\.venv\Scripts\mypy.exe --platform linux       # rutas de código solo-Linux
.\.venv\Scripts\ruff.exe check src tests        # linter
.\.venv\Scripts\python.exe -m build             # paquete en dist/ (no se publica)
.\.venv\Scripts\twine.exe check dist/*          # valida metadatos; NUNCA twine upload
```
En Linux: `python3 -m venv .venv && source .venv/bin/activate` y los mismos
comandos sin `.\.venv\Scripts\`.

**Antes de dar un cambio por terminado** tienen que pasar los cuatro: pytest,
mypy (las dos plataformas) y ruff.

## Estructura
```
src/htb_scaffolder/
├── cli.py        orquestación Typer; único sitio donde los errores pasan a exit code
├── config.py     carga/merge/validación del YAML -> dataclasses congeladas
├── workspace.py  validación de nombre e IP, carpetas, devolver propiedad tras sudo
├── scanner.py    detección de nmap y root, construcción de comandos, fases, Ctrl+C
├── parser.py     XML de nmap -> NmapRun/Host/Port/Script
├── report.py     README con string.Template, escritura atómica
├── log.py        logging a consola y archivo (no renombrar a logging.py)
├── errors.py     jerarquía de excepciones, cada una con su exit_code
└── data/         default_config.yaml, readme_template.md
tests/            pytest; fixtures/ con XML realistas de nmap
```

## Convenciones técnicas
- **Tipado:** todo el código pasa `mypy --strict`. Nada de `Any` sin acotar ni
  `# type: ignore` sin una razón comentada.
- **Subprocess:** siempre lista de argumentos, **nunca** `shell=True`.
- **Tests:** nunca deben necesitar nmap, red ni root. Simula `subprocess.Popen`
  (ver `FixtureNmap` en `tests/test_cli.py` y `FakePopen` en
  `tests/test_scanner.py`). Cada función o bug nuevo lleva su test.
- **Errores previstos:** lanza una subclase de `ScaffolderError` con mensaje
  accionable; la CLI la convierte en mensaje + exit code. Nada de trazas para
  errores previsibles.
- **Validar antes de crear:** cualquier comprobación que pueda fallar va antes de
  tocar el disco. `--dry-run` no puede crear ni ejecutar nada.
- **Plantilla del README:** el front-matter debe seguir siendo YAML válido y
  compatible con `htb-writeups/hooks/machines.py` (`title`, `tags`, `date`,
  `techniques`). Hay tests que lo comprueban; no los debilites.
- **Versión:** solo en `src/htb_scaffolder/__init__.py`.
- **Dependencias:** en tiempo de ejecución solo `typer` y `pyyaml`. Pregúntame
  antes de añadir otra.
