"""python -m cnsa_scan: discover names under your domains, enumerate their TLS and report what to fix.

Everything goes to one folder, output/<UTC time>/ unless --out says otherwise: findings.md
(start there), index.html, hosts.csv and the evidence behind them. Each scan starts from the
names of the previous one. Zone exports go straight to the CNSA assessment: this collector
emits observations, never owner records.
"""
import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import NamedTuple

from dns_tool.__main__ import main as assess
from dns_tool.imports import load_domains

from . import discover, summary, web
from .discover import Discovery
from .enumerate import Endpoint
from .tables import openssl_binary, suite_table
from .tlsprobe import tcp_open

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOMAINS = ROOT / "domains.txt"
DEFAULT_WORDS = ROOT / "wordlists" / "subdomains.txt"
OUTPUT = ROOT / "output"
DEFAULT_PORTS = (443, 8443, 4443, 465, 993, 995, 636)
MX_PORTS = (25, 587)
CERT_FIELDS = ("cert_id", "issuer", "key_algorithm", "key_size", "curve", "certificate_signature", "not_before",
               "expiration_date", "dns_names")


def port_list(text):
    return [int(port) for port in text.split(",") if port.strip()]


def arguments(argv):
    p = argparse.ArgumentParser(prog="python -m cnsa_scan",
                                description="Active DNS discovery and TLS enumeration for domains you own")
    p.add_argument("--domains", type=Path, default=DEFAULT_DOMAINS, metavar="PATH",
                   help="One domain per line (default: domains.txt). Lines of a notes.txt next to it go to the report")
    p.add_argument("--out", type=Path, help="Folder for the results (default: output/<UTC time>)")
    p.add_argument("--previous", type=Path, metavar="HOSTS_CSV",
                   help="Scan to start from and compare with (default: the newest one in output/)")
    p.add_argument("--vantage", choices=("external", "internal"), default="external",
                   help="internal: rows are layer=direct provider=internal, no CDN inference")
    p.add_argument("--zone", action="append", default=[], metavar="ORIGIN=PATH", help="BIND export (repeatable)")
    p.add_argument("--dns-export", action="append", default=[], type=Path, metavar="PATH",
                   help="Route 53 / Cloudflare JSON or owner CSV (repeatable)")
    p.add_argument("--resolvers", metavar="IP[,IP]", help="Resolvers to use (default: the ones of this machine)")
    p.add_argument("--no-crtsh", action="store_true")
    p.add_argument("--no-certspotter", action="store_true")
    p.add_argument("--no-subfinder", action="store_true")
    p.add_argument("--axfr", action=argparse.BooleanOptionalAction, default=False,
                   help="Opt-in (run.sh turns it on): ask each name server once for the whole zone, to see if it gives it to anyone")
    p.add_argument("--wordlist", type=Path, nargs="?", const=DEFAULT_WORDS, metavar="PATH",
                   help="Opt-in brute force, also in child zones (default list: wordlists/subdomains.txt)")
    p.add_argument("--ranges", metavar="CIDR[,CIDR]", help="Own IP ranges: PTR sweep and out-of-range flag")
    p.add_argument("--ports", metavar="P[,P]", default=",".join(map(str, DEFAULT_PORTS)))
    p.add_argument("--origins", type=Path, metavar="PATH",
                   help="Lines fqdn=ip[:port] scanned as layer=origin (behind a CDN)")
    p.add_argument("--no-tls", action="store_true", help="Discovery only: touches no host and writes no report")
    p.add_argument("--fingerprint", action=argparse.BooleanOptionalAction, default=False,
                   help="Opt-in (run.sh turns it on): open the home page of every web service to see which software answers")
    p.add_argument("--fingerprint-only", action="store_true",
                   help="Only the web fingerprint, on the names of the list and of the previous scan")
    p.add_argument("--http-ports", type=port_list, metavar="P[,P]", default="80,8080",
                   help="Ports that the fingerprint tries without TLS")
    p.add_argument("--concurrency", type=int, default=8)
    p.add_argument("--timeout", type=float, default=6.0)
    args = p.parse_args(argv)
    if args.fingerprint_only:  # the names are already known: no public source is asked
        if args.no_tls:
            p.error("--fingerprint-only has to open the pages: it cannot go with --no-tls")
        args.fingerprint = args.no_crtsh = args.no_certspotter = args.no_subfinder = True
    args.fingerprint &= not args.no_tls
    return args


def log(*parts):
    print(*parts, file=sys.stderr, flush=True)


class Target(NamedTuple):
    fqdn: str
    ip: str
    port: int
    layer: str
    provider: str
    own_record: bool   # public address written in your own zone: the certificate there should be yours
    full: bool = True  # False: only look at who answers


def targets_from(disc, args, names):
    """Endpoints of ``names`` worth a TLS probe."""
    ports = [int(x) for x in args.ports.split(",") if x.strip()]
    mx_hosts = {h for e in disc.names.values() for h in e.get("records", {}).get("MX", [])}
    out = []
    for name in sorted(names):
        entry = disc.names[name]
        records = entry.get("records", {})
        addresses = records.get("A") or records.get("AAAA") or []
        if args.vantage == "external":  # from outside, an internal address is some other machine near the scanner
            addresses = [ip for ip in addresses if discover.public(ip)]
        if args.vantage == "internal":
            layer, provider = "direct", "internal"
        elif entry.get("cdn"):
            layer, provider = "edge", entry["cdn"]
        else:
            layer, provider = "direct", ""
        # Every address shows who answers; only the first one is enumerated.
        for ip in addresses[:1] if entry.get("cdn") else addresses:
            own_record = discover.public(ip) and disc.zone_of(entry["final"]) is not None
            for port in ports + (list(MX_PORTS) if name in mx_hosts else []):
                out.append(Target(name, ip, port, layer, provider, own_record, ip == addresses[0]))
    return out


def origins_from(path):
    """Lines ``fqdn=ip[:port]``: the real servers behind a CDN."""
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        fqdn, _, rest = line.partition("=")
        ip, _, port = rest.rpartition(":") if ":" in rest and not rest.count(":") > 1 else (rest, "", "")
        if rest.count(":") > 1 and "]" not in rest:   # bare IPv6 without port
            ip, port = rest, ""
        out.append(Target(fqdn.strip().lower(), ip.strip("[] "), int(port or 443), "origin", "origin", False))
    return out


def certificate_row(base, cert, source):
    return {**base, **{k: cert[k] for k in CERT_FIELDS}, "source": source,
            "dns_names": [n for n in cert["dns_names"] if discover.host_name(n)]}


def scan_one(target, disc, table, binary, pq, timeout, stamp):
    """TLS of one endpoint, or None when there is nothing to report."""
    fqdn, ip, port, layer, provider = target[:5]
    if not tcp_open(ip, port, min(timeout, 3.0)):
        return None
    endpoint = Endpoint(ip, port, fqdn, table, binary, pq, timeout)
    leaf = endpoint.identify()
    result = {"fqdn": fqdn, "ip": ip, "port": port, "layer": layer, "errors": endpoint.errors, "certs": [], "tls": []}
    if leaf and target.own_record and disc.other_owner(leaf):
        # Somebody else's server: say so and leave it alone.
        return {**result, "third_party": {"fqdn": fqdn, "ip": ip, "port": port, "seen": stamp, **leaf}}
    if not target.full:
        return None
    configs, default = endpoint.run(leaf)
    source = f"cnsa_scan {ip}:{port} @ {stamp}"
    base = {"fqdn": fqdn, "layer": layer, "port": port, "provider": provider}
    if leaf:
        result["certs"].append(certificate_row(base, leaf, source))
    if default and (not leaf or default["cert_id"] != leaf["cert_id"]):
        result["certs"].append(certificate_row({**base, "fqdn": ""}, default, source + " (default leaf)"))
    for config in configs:
        result["tls"].append({**base, "cert_id": leaf["cert_id"] if leaf else "", **config, "source": source})
    if configs or leaf:
        result["chain"] = [c["cert_id"] for c in endpoint.chain]
        result["session"] = endpoint.session and {
            k: endpoint.session[k] for k in ("version", "cipher", "group", "temp_key", "peer_signature")}
    return result


def latest(external):
    """hosts.csv of the newest scan in output/, seen from the same side."""
    return max(OUTPUT.glob("[0-9]*Z/hosts.csv" if external else "[0-9]*Z-internal/hosts.csv"), default=None)


def search(disc, args, zones):
    """Look for names in ``zones`` and in every child zone that turns up on the way."""
    while zones:
        if not args.no_crtsh:
            disc.crtsh(zones)
        if args.axfr:
            disc.transfer(zones, args.vantage == "external")
        disc.detect_wildcards(zones)
        if args.wordlist:
            disc.wordlist(args.wordlist, zones)
        zones = disc.find_children()


def main(argv=None):
    args = arguments(argv)
    started = datetime.now(timezone.utc).replace(microsecond=0)
    stamp = started.isoformat().replace("+00:00", "Z")
    external = args.vantage == "external"
    # Only a complete scan ends in Z or -internal: the next one starts from it.
    out = args.out or OUTPUT / (f"{started:%Y%m%dT%H%M%SZ}" + ("" if external else "-internal")
                                + ("-fp" if args.fingerprint_only else ""))
    binary, pq = openssl_binary()
    if not binary:
        raise SystemExit("openssl not found in PATH")
    try:
        signatures = web.Signatures() if args.fingerprint else None
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    domains = load_domains(args.domains)
    resolvers = [r.strip() for r in args.resolvers.split(",")] if args.resolvers else None
    disc = Discovery(domains, resolvers, args.timeout, max(args.concurrency, 20), log)
    notes = args.domains.with_name("notes.txt")
    if notes.exists():
        lines = (line.strip() for line in notes.read_text(encoding="utf-8").splitlines())
        disc.notes.extend(line for line in lines if line and not line.startswith("#"))
    if not pq and not args.fingerprint_only:
        disc.notes.append("OpenSSL without ML-KEM (need 3.5+): PQ groups not probed, TLS rows marked incomplete")

    # Names: your exports, the previous scan and public sources.
    disc.seed()
    for spec in args.zone:
        disc.zone_file(spec)
    for path in args.dns_export:
        disc.dns_export(path)
    earlier = args.previous or latest(external)
    previous = disc.previous(earlier) if earlier else None
    if earlier:
        log(f"starting from the {len(previous)} names of {earlier}")
    elif args.fingerprint_only:
        log("no earlier scan: only the names of the list and their www. A full scan finds the rest")
    if not args.no_certspotter:
        disc.certspotter()
    if not args.no_subfinder:
        disc.subfinder()
    ranges = [r.strip() for r in args.ranges.split(",")] if args.ranges else []
    if ranges:
        disc.ptr_sweep(ranges)
    search(disc, args, domains)

    # DNS, TLS and web, again for the names that only the certificates and redirects of the first hosts show.
    table, results, seen, services, others = suite_table(binary), [], set(), [], []
    visitor = args.fingerprint and web.Visitor(signatures, disc.other_owner, binary, args.timeout)
    origins = [t for t in (origins_from(args.origins) if args.origins else []) if disc.add(t.fqdn, "origins")]

    def probe(target):
        try:
            return scan_one(target, disc, table, binary, pq, args.timeout, stamp)
        except Exception as exc:  # one odd server must not cost the whole scan
            return {"fqdn": target.fqdn, "ip": target.ip, "port": target.port, "layer": target.layer,
                    "errors": [f"{type(exc).__name__}: {exc}"], "certs": [], "tls": []}

    while fresh := disc.names.keys() - seen:
        seen |= fresh
        log(f"resolving {len(fresh)} names")
        disc.resolve_all()
        disc.classify(ranges)
        if args.no_tls:
            break
        targets, origins = targets_from(disc, args, fresh) + origins, []
        if not args.fingerprint_only:
            log(f"probing {len(targets)} endpoints with {binary} (ML-KEM: {pq})")
            with ThreadPoolExecutor(args.concurrency) as pool:
                for item in pool.map(probe, targets):
                    if item:
                        results.append(item)
                        log(f"  {item['fqdn']}:{item['port']} " + (
                            f"WARNING: {item['ip']} answers for {item['third_party']['dns_names'][0]}"
                            if "third_party" in item else f"{len(item['tls'])} versions"
                            + (f" errors={len(item['errors'])}" if item["errors"] else "")))
            for name in (n for r in results for c in r["certs"] for n in c["dns_names"]):
                disc.add(name, "san")
        if args.fingerprint:
            found = web.hosts(targets, args.http_ports, None if args.fingerprint_only else results)
            log(f"opening the home pages of {len(found)} hosts")
            pages = web.scan(found, visitor, max(args.concurrency, 20), log)
            services += pages[0]
            others += pages[1]
            # One step only: a site that makes up names must not keep the scan going.
            for name in web.redirect_hosts(r for r in pages[0] if disc.names[r["fqdn"]]["sources"] != {"redirect"}):
                disc.add(name, "redirect")
        search(disc, args, disc.find_children())

    if args.fingerprint_only:
        web.write(out, services, others, about(args, disc, stamp))
        print(f"{len(web.by_host(services))} hosts with a web service, "
              f"{len({s['name'] for r in services for s in r['software']})} different products")
        print("results:", out / "web.html")
        return
    write(out, args, disc, results, previous, started, {"openssl": binary, "mlkem": pq}, services, others)


def about(args, disc, stamp):
    return {"as_of": stamp, "vantage": args.vantage, "domains": list(disc.domains), "http_ports": args.http_ports}


def write(out, args, disc, results, previous, started, tools, services=(), others=()):
    """Evidence first, so that it survives a failure in the reports."""
    stamp = started.isoformat().replace("+00:00", "Z")
    third_party = [r["third_party"] for r in results if "third_party" in r]
    taken = sorted({t["fqdn"] for t in third_party})
    warning = (f"{len(taken)} host{' answers' if len(taken) == 1 else 's answer'} with another organization's "
               "certificate") if taken else ""
    for name in taken:
        disc.names[name]["classes"] = sorted({*disc.names[name]["classes"], "third_party_address"})

    dns_rows = []
    for name, entry in disc.names.items():
        source = f"cnsa_scan ({','.join(sorted(entry['sources']))}) @ {stamp}"
        records = entry.get("records")
        if records is None:
            continue
        if entry.get("rcode") == "NXDOMAIN":
            dns_rows.append({"fqdn": name, "type": "NXDOMAIN", "proxied": False, "source": source})
        for rrtype in records:
            dns_rows.append({"fqdn": name, "type": "OBSERVED_" + rrtype, "proxied": entry["proxied"],
                             "source": source})
    report = disc.report()
    report["scan"] = {"as_of": stamp, **tools, "vantage": args.vantage, "endpoints": [
        {k: r[k] for k in r if k not in ("certs", "tls")} for r in results if "third_party" not in r]}
    # A certificate on a host of yours may name a domain you forgot, even if it looks like somebody else's.
    apexes = disc.discovered_apexes(n for r in results for c in (*r["certs"], r.get("third_party", {"dns_names": []}))
                                    for n in c["dns_names"])
    report["new_apex"] = apexes
    files = {"discovery.json": report, "dns.json": dns_rows}
    if not args.no_tls:
        report["mail"] = disc.mail()
        if warning:
            report["notes"] = [f"{warning}. Their TLS settings are not assessed here: see findings.md.", *disc.notes]
        files |= {"certs.json": [c for r in results for c in r["certs"]],
                  "tls.json": [t for r in results for t in r["tls"]], "third-party-addresses.json": third_party}
    out.mkdir(parents=True, exist_ok=True)
    for filename, content in files.items():
        (out / filename).write_text(json.dumps(content, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "domains.discovered.txt").write_text("".join(a + "\n" for a in apexes), encoding="utf-8")
    if args.fingerprint:
        try:
            web.write(out, services, others, about(args, disc, stamp))
        except Exception as exc:  # web.json goes first, and the rest does not depend on it
            disc.notes.append(f"web.html is missing: {exc}")
            print("WARNING: web.html was not written:", exc)

    classes = {}
    for entry in disc.names.values():
        for cls in entry.get("classes", []):
            classes[cls] = classes.get(cls, 0) + 1
    print(f"{len(disc.names)} names, {sum(bool(r['tls']) for r in results)} TLS services, "
          f"{len(apexes)} new apex candidates")
    print("classes:", dict(sorted(classes.items())))
    if args.no_tls:
        print("results:", out / "discovery.json")
        return

    counts = {}
    try:
        counts = assess(["--domains", str(args.domains), "--discovery", str(out / "discovery.json"),
                         *(x for kind in ("dns", "certs", "tls") for x in (f"--{kind}", str(out / f"{kind}.json"))),
                         *(x for spec in args.zone for x in ("--zone", spec)),
                         *(x for path in args.dns_export for x in ("--dns", str(path))),
                         "--out", str(out)])["metadata"]["counts"]
    except Exception as exc:  # the findings do not depend on the page
        disc.notes.append(f"index.html is missing: {exc}")
        print("WARNING: index.html was not written:", exc)
    external, finished = args.vantage == "external", datetime.now(timezone.utc)
    rows = summary.hosts(disc, results, external, previous, summary.cloud_ranges(disc.notes), finished, services)
    (out / "findings.md").write_text(summary.findings(rows, results, disc, {
        "started": started, "finished": finished, "ports": args.ports, "mail": report["mail"], "external": external,
        "counts": counts, "previous": previous, "web": len(services) if args.fingerprint else None}), encoding="utf-8")
    summary.write_hosts(rows, out / "hosts.csv")  # last: its presence marks a complete scan
    if warning:
        print(f"WARNING: {warning}. They come first in findings.md")
    print("results:", out / "findings.md")


if __name__ == "__main__":
    main()
