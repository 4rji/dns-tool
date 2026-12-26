# cnsa_scan: summary

## What it does

Finds the subdomains of the domains in `domains.txt`, tests the TLS of each one and writes a report of what to fix.
It takes about an hour.

```
cd dns-tool
.venv/bin/python -m cnsa_scan --wordlist
```

## Where the names come from

- The previous scan, so known names are never lost.
- Certificate transparency logs: crt.sh and Certspotter.
- A list of about 21,000 common subdomain names, sent to each zone's own DNS servers.
- Subdomains that are delegated as zones of their own, searched the same way.
- Other hostnames named in the certificates it finds during the scan, or in the redirects of your web pages.
- Optional: DNS zone exports (BIND, Route 53, Cloudflare) and the company's own IP ranges.

## What it checks

- **DNS:**
  - Names that no longer exist.
  - Broken aliases: a CNAME whose target no longer exists, which someone could take over.
  - Delegated zones and wildcard records.
  - Private addresses published in public DNS.
  - With `--axfr`, which `run.sh` includes: name servers that give a copy of the whole zone to anyone. One request per zone and server.
  - Who hosts each address: Cloudflare, AWS or Google Cloud.
- **Addresses held by someone else:** the address in your DNS answers with another organization's certificate, which
  usually means the cloud provider released it and gave it to another customer.
- **TLS, on ports 443, 8443, 4443, 465, 993, 995 and 636, plus 25 and 587 for mail servers:**
  - Accepted TLS versions (SSL 3.0 to TLS 1.3), cipher suites, key exchange groups including post-quantum ML-KEM, and
    signature algorithms.
  - The certificate: key type and size, issuer, expiry date and the hostnames it covers.
- **Problems flagged:**
  - Expired certificates, or ones that expire within 15 days.
  - Certificates that do not cover their hostname.
  - Services that still accept TLS 1.1 or older.
- **Web software**, with `--fingerprint`, which `run.sh` includes: the products and versions that each home page gives away,
  on the ports with TLS and on 80 and 8080.
- **Mail:** SPF, DMARC, MX and CAA records of each domain.
- **CNSA 1.0 and 2.0:** each service is rated COMPLIANT, NON-COMPLIANT or UNKNOWN against the NSA algorithm suites.
- **Changes:** new names and names whose state changed since the previous scan.

## What you get

One folder per scan, `output/<UTC time>/`:

- `findings.md`: what to fix, most urgent first.
- `hosts.csv`: one row per hostname.
- `index.html`: the CNSA assessment.
- `web.html` and `web.csv`: the web software.
- JSON files with the raw evidence.

## How it behaves

- Read-only: it resolves names, opens TLS connections and, with `--fingerprint`, visits each home page once. It never logs
  in, crawls websites or tries other paths.
- It only connects to hosts under your own domains. An address that answers for another organization gets a single
  handshake and is then left alone.
- It runs from the machine's public IP, so monitoring will record it.

## Limits

- Without zone exports it cannot find every name, and no service can be rated COMPLIANT.
- Behind a CDN it sees the CDN, not the server behind it.
- When a name has several addresses, only the first gets the full TLS test.
- Plain HTTP is only opened to identify its software. It is not rated.
- Software that does not show itself on the home page is not listed.

`README.md` (in Spanish) has every option and the details.
