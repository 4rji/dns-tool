"""Build reproducible exports from the same per-binding assessments."""
import base64
import csv
import gzip
import hashlib
import json
import os
import sqlite3
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from . import PROFILES
from .correlate import inventory
from .policy import assess, FAIL, PASS, UNKNOWN

CERT_FIELDS = ("issuer", "key_algorithm", "key_size", "curve", "certificate_signature",
               "not_before", "expiration_date", "dns_names")
TLS_FIELDS = ("tls_version", "cipher_suites", "key_exchange", "signature_algorithms")


def assemble(importer, policy, now, sample):
    db = importer.db
    rows = []
    for item in inventory(db):
        record = {k: v for k, v in item.items() if k != "certificate"}
        record.update({k: item["certificate"].get(k) for k in CERT_FIELDS})
        for field in TLS_FIELDS:
            values = []
            for config in item["configurations"]:
                value = config[field]
                values.extend([value] if isinstance(value, str) else value)
            record[field] = list(dict.fromkeys(v for v in values if v))
        # Describe certificate-only issues without treating a SAN as proof of deployment.
        record["candidate_flags"] = []
        for candidate in item["san_candidates"]:
            candidate_row = dict(item, certificate=candidate, configurations=[])
            for number, profile in enumerate(PROFILES, 1):
                checks = assess(candidate_row, profile, policy, now)
                for issue in checks["findings"] + checks["warnings"]:
                    record["candidate_flags"].append(
                        f"{candidate['cert_id']} (CNSA {number}.0) {issue}")
        details = {p: assess(item, p, policy, now) for p in PROFILES}
        record["assessments"] = details
        for p in PROFILES:
            record[p] = details[p]["status"]
        rows.append(record)
        db.execute("INSERT INTO results VALUES (?,?,?,?,?,?,?)",
                   (item["fqdn"], item["layer"], item["port"], item["cert_id"],
                    *[record[p] for p in PROFILES], json.dumps(record)))

    counts = {}
    for p in PROFILES:
        stats = Counter(row[p] for row in rows)
        counts[p] = {k: stats[k] for k in (FAIL, UNKNOWN, PASS)}
    # Count exported owners only once even when both edge and origin are present.
    coverage = {}
    for zone in importer.zones:
        local = [r for r in rows if r["zone"] == zone]
        coverage[zone] = {
            "names": len({r["fqdn"] for r in local}),
            "exported_owners": len({r["fqdn"] for r in local if r["owner_in_export"]}),
            "delegations": sorted({r["fqdn"] for r in local
                                   if "NS" in r["dns_records"] and r["fqdn"] != zone}),
        }
    meta = {
        "sample": sample, "as_of": now.isoformat().replace("+00:00", "Z"),
        "policy_revision": policy["revision"],
        "policy_sha256": hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest(),
        "expiry_warning_days": policy["expiry_warning_days"],
        "coverage": coverage, "zone_files": importer.zone_files,
        "excluded_out_of_scope": importer.excluded, "counts": counts,
        "notes": ["Coverage is limited to supplied evidence. Include all export pages, private views "
                  "and delegated child zones to cover every registered name.", *importer.notes],
    }
    db.executemany("INSERT INTO metadata VALUES (?,?)",
                   [(k, json.dumps(v)) for k, v in meta.items()] + [("policy", json.dumps(policy))])
    db.commit()
    return {"metadata": meta, "results": rows}


def cell(value):
    if isinstance(value, list):
        value = " | ".join(value)
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def flat(row, meta):
    result = {"as_of": meta["as_of"], "sample": meta["sample"]}
    for key in ("fqdn", "zone", "layer", "port", "provider", "owner_in_export", "dns_records",
                "cert_id", *CERT_FIELDS, *TLS_FIELDS, *PROFILES, "sources", "candidate_flags"):
        result[key] = cell(row[key])
    result["san_candidates"] = cell([c["cert_id"] for c in row["san_candidates"]])
    for p in PROFILES:
        for kind in ("findings", "warnings", "missing", "recommendations"):
            result[p + "_" + kind] = cell(row["assessments"][p][kind])
    return result


def write_reports(db, report, output):
    output.mkdir(parents=True, exist_ok=True)
    env = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True,
                      undefined=StrictUndefined)
    with TemporaryDirectory(dir=output) as tmp:
        staged = Path(tmp)
        (staged / "inventory.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        with (staged / "inventory.csv").open("w", newline="", encoding="utf-8") as f:
            fields = flat(report["results"][0], report["metadata"]).keys()
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for row in report["results"]:
                writer.writerow(flat(row, report["metadata"]))
        # Compressed copies make the two downloads work even from a standalone file:// page.
        downloads = {}
        for fmt in ("csv", "json"):
            content = (staged / f"inventory.{fmt}").read_bytes()
            downloads[fmt] = base64.b64encode(gzip.compress(content, mtime=0)).decode("ascii")
        html = env.get_template("dashboard.html").render(
            meta=report["metadata"], rows=report["results"], profiles=PROFILES, downloads=downloads)
        (staged / "index.html").write_text(html, encoding="utf-8")
        dest = sqlite3.connect(staged / "inventory.sqlite")
        try:
            db.backup(dest)
        finally:
            dest.close()
        for path in staged.iterdir():
            path.chmod(0o600)
            os.replace(path, output / path.name)
