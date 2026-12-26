# DNS & TLS Inventory

Find every subdomain of the domains you own, check the TLS and certificate of each one, and get a prioritized list of
what to fix. One command does it all:

```sh
./run.sh domains.txt
```

> [!IMPORTANT]
> Scan only domains you own or are authorized to test. The scan is active and comes from your public IP address, so
> name servers and monitoring will record it.

## What it finds

- **Forgotten subdomains**, from certificate transparency logs, a word list of about 21,000 names, delegated child
  zones, earlier scans and, optionally, your own zone exports.
- **Takeover risks**: broken aliases, and addresses that now answer with another organization's certificate.
- **Open zone transfers (AXFR)**: name servers that give a copy of the whole zone to anyone who asks.
- **TLS problems**: old protocol versions, weak ciphers and key exchange, and certificates that are expired, about to
  expire or issued for another name.
- **Web software**: which product and version answers on each host (CMS, applications, frameworks, servers, CDN), from
  what its home page shows.
- **Mail records**: SPF, DMARC, MX and CAA of each domain.
- **CNSA 1.0 and 2.0 readiness**, including post-quantum ML-KEM and ML-DSA. Each service is rated `COMPLIANT`,
  `NON-COMPLIANT` or `UNKNOWN`.
- **Changes** since the previous scan.

## Requirements

- Linux or macOS with Bash
- Python 3.12 or newer
- OpenSSL. Version 3.5 or newer enables the post-quantum checks.
- Optional: [subfinder](https://github.com/projectdiscovery/subfinder), for more passive sources
- Optional: [Codex CLI](https://developers.openai.com/codex/cli) and [Claude Code](https://code.claude.com/docs), for the AI validation

`run.sh` creates the virtual environment and installs the Python packages the first time.

## Quick start

```sh
git clone https://github.com/4rji/dns-tool.git
cd dns-tool
echo "example.com" > my-domains.txt
./run.sh my-domains.txt
```

The list has one domain or subdomain per line, without `https://` or `*.`. Comments start with `#`. A domain already
covers everything below it.

A scan of 7 domains with about 500 hosts takes around an hour. Results are written at the end, so use `tmux` over SSH.

## Common tasks

| Task | Command |
|---|---|
| Full scan and dashboard | `./run.sh domains.txt` |
| Only the names in the list (fast) | `./run.sh hosts.txt --wordlist /dev/null --no-crtsh --no-certspotter --no-subfinder` |
| Only the web fingerprint: the software of each host | `./run.sh domains.txt -fp` |
| Discovery only, no connection to the hosts | `./run.sh domains.txt --no-tls` |
| Full scan without the zone transfer check | `./run.sh domains.txt --no-axfr` |
| Full scan without opening the home pages | `./run.sh domains.txt --no-fingerprint` |
| Add a zone export | `./run.sh domains.txt --zone example.com=/path/example.com.zone` |
| Full scan without the AI validation | `./run.sh domains.txt -sk` |
| Full scan with the AI validation, without the question | `./run.sh domains.txt -y` |
| Scan from inside the network | `./run.sh domains.txt --vantage internal --resolvers 10.0.0.53` |

Options go after the list and can be combined. See them all with `.venv/bin/python -m cnsa_scan --help`.

## Results

Each run gets a folder named after its UTC start time.

| File | Contents |
|---|---|
| `output/<time>/findings.md` | What to fix, most urgent first. **Start here.** |
| `output/<time>/hosts.csv` | One row per name: state, address, provider, certificate, TLS versions and web software |
| `output/<time>/index.html` | Detailed CNSA assessment |
| `output/<time>/web.html` | Web fingerprint: software totals and a table to filter. `web.csv` has the same data. With `-fp` the folder ends in `-fp` |
| `output/<time>/*.json` | Raw DNS, certificate, TLS and web evidence |
| `reports/<time>/index.html` | Dashboard with one tab per domain |
| `reports/<time>/ai-validation.md` | Possible errors of the dashboard, found by Codex and Claude. The `.json` file has the full answers |

> [!WARNING]
> Results list hostnames, addresses and weaknesses. Git ignores `output/`, `reports/` and `.txt` lists in the root
> folder. Keep it that way if your copy of this repository is public.

## How it works

1. **Discover** names from every source, and repeat the search in each child zone found.
2. **Resolve** them and flag dead names, broken aliases and private addresses.
3. **Probe** TLS on ports 443, 8443, 4443, 465, 993, 995 and 636, plus 25 and 587 on mail servers.
4. **Identify** the web software: open each home page once, on the ports with TLS and on 80 and 8080.
5. **Assess** the evidence against the policy in `policies/cnsa.yaml`.
6. **Report** the findings, the CSV files and the dashboard.

The tool is read-only. It resolves names, asks once for each zone transfer, opens TLS connections and visits each home
page once. It never logs in, crawls websites or tries other paths. An address that belongs to another organization gets a single handshake and is then left alone.

## Web fingerprint

The full scan includes it. The "Technology" column of the dashboard shows the most used application and web server of each
domain in the overview, and the ones of each host in "All names". A click opens the rest. To run only this part:

```sh
./run.sh domains.txt -fp
```

It checks the names of the list, their `www` and every name of the previous scan, so run a full scan first. It asks no
public source, tests no TLS settings and sends nothing to the AI reviewers. It opens the page with the results at the end.

Each visit asks for the home page, the redirects that stay on the same service and the icon, as a browser does. It keeps
the names of the cookies, not their values.

The products are in [signatures/web.yaml](signatures/web.yaml), about 370 of them. The file explains how to add your own.

## AI validation

When the dashboard is ready, Codex CLI and Claude CLI can compare it with the evidence of the scan, each on its own. They
look for wrong numbers, missing findings, false positives and misleading text. The terminal shows a summary.

> [!IMPORTANT]
> This step sends the report and the scan evidence (hostnames, addresses, certificates, web software and
> weaknesses) to OpenAI, Anthropic or both. `run.sh` asks for confirmation first.

Before the scan starts, `run.sh` checks which of the two is installed and logged in, and asks:

| Answer | Result |
|---|---|
| Enter | All the available reviewers |
| `1` or `2` | Only that reviewer, when both are available |
| `s` | Skip the validation, send nothing |

`-y` or `--yes` uses all the available reviewers without asking. `-sk` or `--skip-ai-validation` skips the validation. Without
a terminal, as in cron, nothing is sent unless you use `-y`.

The colors only show in a terminal. Set `NO_COLOR=1` to turn them off.

- **Login:** it uses your subscriptions. Run `codex login` and `claude auth login` once. API keys in the environment are
  removed, and a CLI that is logged in with an API key is refused.
- **Safety:** the reviewers read a temporary copy with read-only tools and never change `index.html`. If one fails, the
  other one still runs, and the summary says that the validation was not completed.
- **Reliability:** they can be wrong. Each error must quote the report and the evidence, and a script looks for both
  quotes in the files. The ones it does not find are marked as unconfirmed.

| Variable | Default |
|---|---|
| `AI_VALIDATION_CODEX_MODEL` | `gpt-6.3-astra` |
| `AI_VALIDATION_CLAUDE_MODEL` | `claude-opus-5-5` |
| `AI_VALIDATION_EFFORT` | `medium` |
| `AI_VALIDATION_TIMEOUT` | `900` seconds for each reviewer |

To validate a report again:

```sh
.venv/bin/python -m ai_validation output/<time> reports/<time> --domains domains.txt
```

This command does not ask. Add `--reviewers codex` or `--reviewers claude` to use only one.

The instructions for the reviewers are in [ai_validation/prompt.md](ai_validation/prompt.md).

## Limits

- Without zone exports it cannot guarantee a complete list of names, and no service can be rated `COMPLIANT`.
- Behind a CDN it sees the CDN, not the server behind it. Use `--origins` to add the real servers.
- When a name has several addresses, only the first one gets the full TLS test.
- The web fingerprint knows what the home page shows. Software that hides itself is not listed, versions are the ones the
  page says, and a site behind a browser check is marked as not seen.
- A refused or unanswered zone transfer describes this scanner only. Other addresses may be allowed.

## Project layout

| Path | Purpose |
|---|---|
| `run.sh` | Full scan and dashboard in one command |
| `cnsa_scan/` | DNS discovery, TLS collection and web fingerprint |
| `dns_tool/` | Import, SQLite storage, correlation, policy checks and detailed reports |
| `ssl_inventory/` | Offline assessment of saved evidence, with synthetic samples |
| `summary_builder.py` | Dashboard with one tab per domain and a service CSV |
| `ai_validation/` | Review of the dashboard by Codex CLI and Claude CLI, with its instructions and answer format |
| `policies/`, `wordlists/`, `signatures/` | CNSA profiles, subdomain candidates and web products |
| `domains.example.txt` | Example of a domain list. Lines of an optional `notes.txt` next to your list go to the reports |
| `tests/`, `ssl_inventory/tests/` | Regression tests |
| `output/`, `reports/` | Scan evidence and generated dashboards, created by each run |
| `docs/` | NSA advisory behind the CNSA policy |

## Tests

```sh
.venv/bin/python -m unittest
```

They use local DNS, web and TLS servers and do not reach the network. Some need `127.0.0.2` to `127.0.0.4`,
which macOS does not enable by default:

```sh
for n in 2 3 4; do sudo ifconfig lo0 alias 127.0.0.$n up; done
```

## Documentation

- [QUICK-README.md](QUICK-README.md): each step by hand, background runs and offline assessment
- [readme_run.sh.md](readme_run.sh.md): `run.sh` guide, in Spanish
- [cnsa_scan/SUMMARY.md](cnsa_scan/SUMMARY.md): what the collector checks
- [cnsa_scan/README.md](cnsa_scan/README.md): every option in detail, in Spanish
- [ssl_inventory/README.md](ssl_inventory/README.md): offline inputs and policy format

## License and credits

Released under the [MIT license](LICENSE).

The word list merges two lists of [SecLists](https://github.com/danielmiessler/SecLists), under the MIT license included at
the top of `wordlists/subdomains.txt`.
