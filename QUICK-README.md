# DNS & SSL Inventory

Run DNS discovery and TLS inventory for the domains in `domains.txt`, then build the English dashboard.

## Setup

```sh
cd dns-tool
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
export PATH="$(go env GOPATH)/bin:$PATH"
.venv/bin/python --version
openssl version
subfinder -version
```

Subfinder is optional. OpenSSL 3.5 or newer enables the post-quantum checks.

## Full scan and dashboard

Copy `domains.example.txt` to `domains.txt`, list your domains in it and run the following from the project root. `./run.sh domains.txt` does all of it in one step. Each domain includes its discovered subdomains. The word list also searches delegated child zones.

```sh
DNS_RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
DNS_SCAN_OUTPUT="$PWD/output/$DNS_RUN_ID"
DNS_REPORT_OUTPUT="$PWD/reports/$DNS_RUN_ID"
.venv/bin/python -m cnsa_scan --wordlist --out "$DNS_SCAN_OUTPUT"
.venv/bin/python summary_builder.py "$DNS_SCAN_OUTPUT" \
  --domains domains.txt --out "$DNS_REPORT_OUTPUT"
```

Add `--fingerprint` to the first command to identify the software of each web service, as `run.sh` does. To do only that, on the names of `domains.txt` and of the newest scan, run `.venv/bin/python -m cnsa_scan --fingerprint-only` and open the `web.html` it names.

To have Codex CLI and Claude CLI review the dashboard, as `run.sh` does, run the following. It does not ask, and it sends the report and the evidence to OpenAI and Anthropic. Add `--reviewers codex` or `--reviewers claude` to use only one.

```sh
.venv/bin/python -m ai_validation "$DNS_SCAN_OUTPUT" "$DNS_REPORT_OUTPUT" --domains domains.txt
```

Open `$DNS_REPORT_OUTPUT/index.html`. The companion service CSV is `cnsa-fqdns.csv`. The scan directory contains `findings.md`, `hosts.csv`, detailed inventory exports and the raw DNS, certificate and TLS evidence. The lines of an optional `notes.txt` go to the report.

## Run in the background

Use this block instead of the foreground scan, on Linux. Keep the printed PID and output path.

```sh
DNS_RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)
DNS_SCAN_OUTPUT="$PWD/output/$DNS_RUN_ID"
DNS_REPORT_OUTPUT="$PWD/reports/$DNS_RUN_ID"
mkdir -p "$DNS_SCAN_OUTPUT"
setsid nohup .venv/bin/python -u -m cnsa_scan --wordlist \
  --out "$DNS_SCAN_OUTPUT" > "$DNS_SCAN_OUTPUT/scan.log" 2>&1 < /dev/null &
DNS_SCAN_PID=$!
printf 'PID %s\nScan output %s\n' "$DNS_SCAN_PID" "$DNS_SCAN_OUTPUT"
tail -f "$DNS_SCAN_OUTPUT/scan.log"
```

Press Ctrl+C to stop following the log. The scan continues. A completed scan ends with a `results` line pointing to `findings.md` and writes `hosts.csv` last. Once it finishes, build the summary.

```sh
.venv/bin/python summary_builder.py "$DNS_SCAN_OUTPUT" \
  --domains domains.txt --out "$DNS_REPORT_OUTPUT"
```

If you reopen the shell, set `DNS_SCAN_OUTPUT` and `DNS_REPORT_OUTPUT` to the corresponding run directories first.

## Offline examples and tests

These commands read local evidence. The sample dashboard is `reports/sample/index.html`.

```sh
.venv/bin/python -m ssl_inventory --sample
.venv/bin/python -m ssl_inventory \
  --bundle "$DNS_SCAN_OUTPUT" --out reports/reassessment
.venv/bin/python -m unittest discover -v
```

Policies are configurable in `policies/`. Missing evidence remains `UNKNOWN`. A complete registered-name inventory requires authoritative zone exports. CDN edge observations do not establish origin settings.
