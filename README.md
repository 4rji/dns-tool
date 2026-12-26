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
- **Mail records**: SPF, DMARC, MX and CAA of each domain.
- **CNSA 1.0 and 2.0 readiness**, including post-quantum ML-KEM and ML-DSA. Each service is rated `COMPLIANT`,
  `NON-COMPLIANT` or `UNKNOWN`.
- **Changes** since the previous scan.

## Requirements

- Linux or macOS with Bash
- Python 3.12 or newer
- OpenSSL. Version 3.5 or newer enables the post-quantum checks.
- Optional: [subfinder](https://github.com/projectdiscovery/subfinder), for more passive sources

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
| Discovery only, no connection to the hosts | `./run.sh domains.txt --no-tls` |
| Full scan without the zone transfer check | `./run.sh domains.txt --no-axfr` |
| Add a zone export | `./run.sh domains.txt --zone example.com=/path/example.com.zone` |
| Scan from inside the network | `./run.sh domains.txt --vantage internal --resolvers 10.0.0.53` |

Options go after the list and can be combined. See them all with `.venv/bin/python -m cnsa_scan --help`.

## Results

Each run gets a folder named after its UTC start time.

| File | Contents |
|---|---|
| `output/<time>/findings.md` | What to fix, most urgent first. **Start here.** |
| `output/<time>/hosts.csv` | One row per name: state, address, provider, certificate and TLS versions |
| `output/<time>/index.html` | Detailed CNSA assessment |
| `output/<time>/*.json` | Raw DNS, certificate and TLS evidence |
| `reports/<time>/index.html` | Dashboard with one tab per domain |

> [!WARNING]
> Results list hostnames, addresses and weaknesses. Git ignores `output/`, `reports/` and `.txt` lists in the root
> folder. Keep it that way if your copy of this repository is public.

## How it works

1. **Discover** names from every source, and repeat the search in each child zone found.
2. **Resolve** them and flag dead names, broken aliases and private addresses.
3. **Probe** TLS on ports 443, 8443, 4443, 465, 993, 995 and 636, plus 25 and 587 on mail servers.
4. **Assess** the evidence against the policy in `policies/cnsa.yaml`.
5. **Report** the findings, the CSV files and the dashboard.

The tool is read-only. It resolves names, asks once for each zone transfer and opens TLS connections. It never logs in
or crawls websites. An address that belongs to another organization gets a single handshake and is then left alone.

## Limits

- Without zone exports it cannot guarantee a complete list of names, and no service can be rated `COMPLIANT`.
- Behind a CDN it sees the CDN, not the server behind it. Use `--origins` to add the real servers.
- When a name has several addresses, only the first one gets the full TLS test.
- A refused or unanswered zone transfer describes this scanner only. Other addresses may be allowed.

## Project layout

| Path | Purpose |
|---|---|
| `run.sh` | Full scan and dashboard in one command |
| `cnsa_scan/` | DNS discovery and TLS collection |
| `dns_tool/` | Import, SQLite storage, correlation, policy checks and detailed reports |
| `ssl_inventory/` | Offline assessment of saved evidence, with synthetic samples |
| `summary_builder.py` | Dashboard with one tab per domain and a service CSV |
| `policies/`, `wordlists/` | CNSA profiles and subdomain candidates |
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
