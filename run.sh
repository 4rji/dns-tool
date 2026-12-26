#!/usr/bin/env bash
# Full scan and dashboard for any domain list.
#
#   ./run.sh domains.txt                 full scan
#   ./run.sh domains.txt --no-tls        discovery only, touches no host
#   ./run.sh domains.txt --no-axfr       without asking for zone transfers
#   ./run.sh domains.txt --no-crtsh      any other cnsa_scan option works too
set -euo pipefail

if [ $# -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  echo "usage: ./run.sh DOMAINS_FILE [cnsa_scan options]" >&2
  exit 2
fi
if [ ! -f "$1" ]; then
  echo "run.sh: file not found: $1" >&2
  exit 1
fi

# The list may be anywhere; everything else is relative to this folder.
DOMAINS="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
shift
cd "$(dirname "${BASH_SOURCE[0]}")"
export PATH="$PATH:$HOME/go/bin" PYTHONUNBUFFERED=1   # go/bin: subfinder, if installed
PY=.venv/bin/python

if ! "$PY" -c 'import dns, jinja2, yaml' 2>/dev/null; then
  echo "== Preparing .venv"
  python3 -m venv .venv
  "$PY" -m pip install -q -r requirements.txt
fi

# Stop on a malformed list before creating any folder.
"$PY" - "$DOMAINS" <<'PYTHON'
import sys
from pathlib import Path
from dns_tool.imports import load_domains
try:
    print("== Domains:", ", ".join(load_domains(Path(sys.argv[1]))))
except ValueError as exc:
    sys.exit(f"run.sh: {exc}")
PYTHON

RUN="$(date -u +%Y%m%dT%H%M%SZ)"
case " $* " in
  *" --vantage internal "*|*" --vantage=internal "*) RUN="$RUN-internal" ;;   # compared only with internal scans
esac
SCAN="output/$RUN"
REPORT="reports/$RUN"
mkdir -p "$SCAN"

echo "== Scanning into $SCAN (log: $SCAN/scan.log)"
"$PY" -m cnsa_scan --wordlist wordlists/subdomains.txt --axfr "$@" --domains "$DOMAINS" --out "$SCAN" 2>&1 | tee "$SCAN/scan.log"

if [ ! -f "$SCAN/hosts.csv" ]; then   # --no-tls writes no report
  echo "== Discovery only: $SCAN/discovery.json"
  exit 0
fi

echo "== Building the dashboard"
"$PY" summary_builder.py "$SCAN" --domains "$DOMAINS" --out "$REPORT"

echo
echo "Findings:  $PWD/$SCAN/findings.md"
echo "Dashboard: $PWD/$REPORT/index.html"
if [ "$(uname)" = Darwin ]; then
  open "$REPORT/index.html" || true
elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null; then
  xdg-open "$REPORT/index.html" >/dev/null 2>&1 || true
fi
