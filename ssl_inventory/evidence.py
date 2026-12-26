"""Prepare local evidence for the existing SQLite importer and CNSA evaluator."""
import hashlib
import json
from pathlib import Path

import dns.rdatatype

from dns_tool.imports import bind_zone, load_table
from dns_tool.store import Importer, clean


def manifest(paths):
    """Identify the local inputs without copying their contents or absolute paths."""
    for kind, path in paths:
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        yield {"kind": kind, "file": path.name, "sha256": digest}


class Evidence(Importer):
    """Use the shared schemas, retaining original source labels and negative evidence."""

    def dns(self, row, source):
        kind = clean(row.get("type") or row.get("Type")).upper()
        # Only a record type or an explicit owner export can establish registration.
        # Keep raw query states separate from authoritative records.
        if not kind:
            kind = "OBSERVED_NAME"
        elif kind in {"TIMEOUT", "NODATA", "NOERROR", "FORMERR", "NOTIMP", "ERROR"}:
            kind = "OBSERVED_" + kind
        elif kind not in {"OWNER", "NXDOMAIN", "SERVFAIL", "REFUSED"} and not kind.startswith(
            ("OBSERVED_", "NODATA_")
        ):
            try:
                dns.rdatatype.from_text(kind)
            except dns.rdatatype.UnknownRdatatype as exc:
                raise ValueError(f"Unrecognized DNS type {kind!r}") from exc
        super().dns({**row, "type": kind}, source)

    def table(self, kind, path):
        ingest = {"dns": self.dns, "certs": self.certificate, "tls": self.tls}[kind]

        def ingest_with_source(row, reference):
            label = clean(row.get("source"))
            ingest(row, f"{reference} · {label}" if label else reference)

        load_table(path, ingest_with_source)


def load_files(loader, zones, tables):
    for spec in zones:
        bind_zone(spec, loader)
    for kind, path in tables:
        loader.table(kind, path)


def record_metadata(db, report, **entries):
    """Keep the report and the queryable snapshot in sync after adding provenance."""
    report["metadata"].update(entries)
    with db:
        db.executemany("INSERT OR REPLACE INTO metadata VALUES (?,?)",
                       [(key, json.dumps(value)) for key, value in entries.items()])


def bundle(directory):
    return [(kind, directory / f"{kind}.json") for kind in ("dns", "certs", "tls")]


def input_paths(domains, policy, zones, tables):
    return [("scope", domains), ("policy", policy),
            *(("zone", Path(spec.partition("=")[2])) for spec in zones), *tables]
