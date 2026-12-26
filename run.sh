#!/usr/bin/env bash
# Full scan and dashboard for any domain list.
#
#   ./run.sh domains.txt                 full scan
#   ./run.sh domains.txt -fp             only the web fingerprint: which software answers on each host (also --fingerprint-only)
#   ./run.sh domains.txt --no-tls        discovery only, touches no host
#   ./run.sh domains.txt --no-axfr       without asking for zone transfers
#   ./run.sh domains.txt --no-fingerprint  without opening the home pages
#   ./run.sh domains.txt --no-crtsh      any other cnsa_scan option works too
#   ./run.sh domains.txt -sk             without the AI validation (also --skip-ai-validation)
#   ./run.sh domains.txt -y              AI validation by the available reviewers, without asking (also --yes)
set -euo pipefail

if [ -n "${AI_VALIDATION_RUNNING:-}" ]; then
  echo "run.sh: a reviewer of the AI validation cannot start a scan" >&2
  exit 1
fi

# Colors only for a person at a terminal, as in dns_tool/colors.py.
TITLE="" GREEN="" YELLOW="" OFF=""
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != dumb ]; then
  TITLE=$'\033[1;36m' GREEN=$'\033[32m' YELLOW=$'\033[33m' OFF=$'\033[0m'
fi
step() { echo "$TITLE== $1$OFF${2:-}"; }
show() {   # open a page, if this machine has a desktop
  if [ "$(uname)" = Darwin ]; then
    open "$1" || true
  elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ] && command -v xdg-open >/dev/null; then
    xdg-open "$1" >/dev/null 2>&1 || true
  fi
}

# Take out the options of this script; cnsa_scan gets all the others.
AI_VALIDATION=ask FINGERPRINT_ONLY=""
for arg in "$@"; do
  shift
  case "$arg" in
    -sk|--skip-ai-validation) AI_VALIDATION=skip ;;
    -y|--yes) [ "$AI_VALIDATION" = skip ] || AI_VALIDATION=yes ;;   # -sk wins
    -fp|--fingerprint-only) FINGERPRINT_ONLY=yes ;;
    *) set -- "$@" "$arg" ;;
  esac
done

if [ $# -lt 1 ] || [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
  echo "usage: ./run.sh DOMAINS_FILE [-fp | --fingerprint-only] [-sk | --skip-ai-validation] [-y | --yes] [cnsa_scan options]" >&2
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
  step "Preparing .venv"
  python3 -m venv .venv
  "$PY" -m pip install -q -r requirements.txt
fi

# Stop on a malformed list before creating any folder.
"$PY" - "$DOMAINS" <<'PYTHON'
import sys
from pathlib import Path
from dns_tool.colors import domain_list, painter
from dns_tool.imports import load_domains
paint = painter(sys.stdout)
try:
    print(paint("== Domains:", "title"), domain_list(load_domains(Path(sys.argv[1])), paint))
except ValueError as exc:
    sys.exit(f"run.sh: {exc}")
PYTHON

# Ask now and not after the scan, which can take hours. Without TLS there is no report to review, and -fp sends nothing.
REVIEWERS=""
if [ -z "$FINGERPRINT_ONLY" ] && [ "$AI_VALIDATION" != skip ] && [[ " $* " != *" --no-tls "* ]]; then
  if [ "$AI_VALIDATION" = yes ]; then
    REVIEWERS="$("$PY" -m ai_validation.choose --yes)"
  else
    REVIEWERS="$("$PY" -m ai_validation.choose)"
  fi
fi

RUN="$(date -u +%Y%m%dT%H%M%SZ)"
case " $* " in
  *" --vantage internal "*|*" --vantage=internal "*) RUN="$RUN-internal" ;;   # compared only with internal scans
esac
if [ -n "$FINGERPRINT_ONLY" ]; then   # -fp: the next full scan does not start from this folder
  SCAN="output/$RUN-fp"
  mkdir -p "$SCAN"
  step "Web fingerprint into $SCAN" " (log: $SCAN/scan.log)"
  "$PY" -m cnsa_scan --fingerprint-only "$@" --domains "$DOMAINS" --out "$SCAN" 2>&1 | tee "$SCAN/scan.log"
  echo
  echo "Web fingerprint: $GREEN$PWD/$SCAN/web.html$OFF"
  show "$SCAN/web.html"
  exit 0
fi

SCAN="output/$RUN"
REPORT="reports/$RUN"
mkdir -p "$SCAN"

step "Scanning into $SCAN" " (log: $SCAN/scan.log)"
"$PY" -m cnsa_scan --wordlist wordlists/subdomains.txt --fingerprint --axfr "$@" --domains "$DOMAINS" --out "$SCAN" 2>&1 | tee "$SCAN/scan.log"

if [ ! -f "$SCAN/hosts.csv" ]; then   # --no-tls writes no report
  step "Discovery only:" " $GREEN$SCAN/discovery.json$OFF"
  exit 0
fi

step "Building the dashboard"
"$PY" summary_builder.py "$SCAN" --domains "$DOMAINS" --out "$REPORT"

echo
echo "Findings:  $GREEN$PWD/$SCAN/findings.md$OFF"
echo "Dashboard: $GREEN$PWD/$REPORT/index.html$OFF"
show "$REPORT/index.html"

echo
if [ -z "$REVIEWERS" ]; then
  step "AI validation skipped:" " ${YELLOW}the report was not reviewed$OFF"
else
  step "AI validation"
  "$PY" -m ai_validation "$SCAN" "$REPORT" --domains "$DOMAINS" --reviewers "$REVIEWERS" || echo "The scan and the dashboard are complete and were not changed."
fi
