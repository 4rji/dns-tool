"""Command line entry point. There is no resolver or TLS client in this tool."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3

import yaml

from .imports import bind_zone, load_domains, load_table, saved_inventory
from .policy import load_policy
from .reports import assemble, write_reports
from .store import database, Importer, instant

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DOMAINS = ROOT / "domains.txt"
DEFAULT_POLICY = ROOT / "policies" / "cnsa.yaml"


def arguments(argv):
    parser = argparse.ArgumentParser(prog="python -m dns_tool", description="Offline DNS and TLS inventory")
    parser.add_argument("--domains", type=Path, default=DEFAULT_DOMAINS, metavar="PATH",
                        help="Domains in scope, one per line (default: domains.txt next to the README)")
    parser.add_argument("--zone", action="append", default=[], metavar="ORIGIN=PATH",
                        help="BIND zone export. Repeat for each child zone.")
    for option, desc in (
        ("dns", "DNS owner CSV/JSON, Route 53 or Cloudflare JSON"),
        ("certs", "Certificate inventory CSV/JSON"),
        ("tls", "TLS configuration CSV/JSON"),
        ("saved-report", "Saved project DNS and SSL inventory HTML or JSON"),
        ("discovery", "discovery.json of cnsa_scan: its notes are printed on the page"),
    ):
        parser.add_argument("--" + option, action="append", type=Path, default=[],
                            metavar="PATH", help=desc + " (repeatable)")
    parser.add_argument("--as-of", help="ISO date or timestamp with timezone (default now)")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--out", type=Path, required=True, help="Dedicated output directory")
    parser.add_argument("--sample", action="store_true", help="Mark every export as synthetic")
    args = parser.parse_args(argv)
    if not any((args.zone, args.dns, args.certs, args.tls, args.saved_report)):
        parser.error("Provide at least one inventory file.")
    return args


def main(argv=None):
    args = arguments(argv)
    with closing(database()) as db:
        policy = load_policy(args.policy)
        now = instant(args.as_of) if args.as_of else datetime.now(timezone.utc).replace(microsecond=0)
        inputs = [*args.dns, *args.certs, *args.tls, *args.saved_report, *args.discovery,
                  args.policy, args.domains, *(Path(spec.partition("=")[2]) for spec in args.zone)]
        targets = {args.out.resolve() / filename for filename in
                   ("inventory.json", "inventory.csv", "index.html", "inventory.sqlite")}
        if any(file.resolve() in targets for file in inputs):
            raise ValueError("Choose an output directory separate from the input files")
        loader = Importer(db, load_domains(args.domains))
        for spec in args.zone:
            bind_zone(spec, loader)
        for paths, handler in ((args.dns, loader.dns), (args.certs, loader.certificate),
                               (args.tls, loader.tls)):
            for path in paths:
                load_table(path, handler)
        for path in args.saved_report:
            saved_inventory(path, loader)
        for path in args.discovery:
            loader.notes.extend(json.loads(path.read_text(encoding="utf-8"))["notes"])
        report = assemble(loader, policy, now, args.sample)
        write_reports(db, report, args.out)
    print(f"{len(report['results'])} rows · {args.out / 'index.html'}")
    for profile, counts in report["metadata"]["counts"].items():
        print(profile, counts)
    return report


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
        raise SystemExit(f"Inventory error: {exc}") from exc
