"""Command line for local inventory reports. No collection or remote lookups."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

import yaml

from dns_tool.imports import load_domains
from dns_tool.policy import load_policy
from dns_tool.reports import assemble, write_reports
from dns_tool.store import database, instant
from . import DOMAINS, POLICY, ROOT, SAMPLES
from .evidence import Evidence, bundle, input_paths, load_files, manifest, record_metadata


def arguments(argv):
    parser = argparse.ArgumentParser(
        prog="python -m ssl_inventory",
        description="Build an offline DNS and SSL inventory from local evidence.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--sample", action="store_true", help="Use only the included synthetic dataset")
    mode.add_argument("--bundle", type=Path, help="Directory with dns.json, certs.json and tls.json")
    parser.add_argument("--domains", type=Path, help="One zone per line (default: domains.txt)")
    parser.add_argument("--policy", type=Path, help="Path to a full CNSA YAML policy")
    parser.add_argument("--as-of", help="UTC date or ISO timestamp with offset")
    parser.add_argument("--zone", action="append", default=[], metavar="ORIGIN=FILE",
                        help="BIND master file (repeatable)")
    for key, label in (("dns", "DNS owner export"), ("certs", "Certificate inventory"),
                       ("tls", "TLS configuration report")):
        parser.add_argument("--" + key, type=Path, action="append", default=[], metavar="FILE",
                            help=label + " in CSV or JSON (repeatable)")
    parser.add_argument("--out", type=Path, help="Dedicated directory under reports/ by default")
    args = parser.parse_args(argv)
    custom_files = any((args.zone, args.dns, args.certs, args.tls, args.bundle))
    if args.sample and (custom_files or args.domains):
        parser.error("Use --sample alone, or supply local files for a custom assessment.")
    if not (args.sample or custom_files or args.domains):
        parser.error("Select --sample or local inventory files.")
    args.mode = "sample" if args.sample else "custom"
    args.out = (args.out or ROOT / "reports" / args.mode).resolve()
    args.domains = args.domains or (SAMPLES / "domains.txt" if args.sample else DOMAINS)
    args.policy = args.policy or POLICY
    return args


def inputs(args):
    if args.sample:
        return [f"example.test={SAMPLES / 'example.test.zone'}"], [
            ("dns", SAMPLES / "dns.json"), ("certs", SAMPLES / "certs.csv"),
            ("tls", SAMPLES / "tls.json")]
    tables = bundle(args.bundle) if args.bundle else []
    for kind in ("dns", "certs", "tls"):
        tables.extend((kind, path) for path in getattr(args, kind))
    return args.zone, tables


def check_destination(args, paths):
    """Only refresh a matching report. Do not replace unrelated inputs or mix datasets."""
    out = args.out
    names = {"index.html", "inventory.csv", "inventory.json", "inventory.sqlite", "domains.txt", "policy.yaml"}
    targets = {out / name for name in names}
    if out in {DOMAINS.parent.resolve(), ROOT, SAMPLES} or any(
        path.resolve() in targets for _, path in paths
    ):
        raise ValueError("Use an output directory separate from the sources.")
    if not any(path.exists() for path in targets):
        return
    previous = out / "inventory.json"
    if previous.is_file():
        with previous.open(encoding="utf-8") as stream:
            meta = json.load(stream).get("metadata", {})
        if meta.get("report_mode") == args.mode:
            return
    raise ValueError("The destination contains another report or unrelated files. Choose a new --out.")


def publish(db, report, out, policy_path):
    """Stage all outputs together. The original evidence and previous reports are read-only."""
    out.mkdir(mode=0o700, parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out) as tmp:
        folder = Path(tmp)
        scope = list(report["metadata"]["coverage"])
        (folder / "domains.txt").write_text("\n".join(scope) + "\n", encoding="utf-8")
        (folder / "policy.yaml").write_bytes(policy_path.read_bytes())
        write_reports(db, report, folder)
        for path in folder.iterdir():
            path.chmod(0o600)
            os.replace(path, out / path.name)


def main(argv=None):
    args = arguments(argv)
    zones, tables = inputs(args)
    paths = input_paths(args.domains, args.policy, zones, tables)
    check_destination(args, paths)
    cutoff = args.as_of
    if args.sample and not cutoff:
        cutoff = "2026-12-17"
    now = instant(cutoff) if cutoff else datetime.now(timezone.utc).replace(microsecond=0)
    with closing(database()) as db:
        loader = Evidence(db, load_domains(args.domains))
        policy = load_policy(args.policy)
        load_files(loader, zones, tables)
        report = assemble(loader, policy, now, args.sample)
        record_metadata(db, report, inputs=list(manifest(paths)), report_mode=args.mode)
        publish(db, report, args.out, args.policy)
    meta = report["metadata"]
    print(f"{len(meta['coverage'])} zones · {len(report['results'])} records · {meta['as_of']}")
    for name, counts in meta["counts"].items():
        print(name, counts)
    print(args.out / "index.html")
    return report


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, yaml.YAMLError) as exc:
        raise SystemExit(f"Inventory error: {exc}") from exc
