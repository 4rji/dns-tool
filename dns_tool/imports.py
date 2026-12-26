"""Read local inventories, exported zone files and saved project evidence."""
import csv
import json
from html.parser import HTMLParser
from pathlib import Path

import dns.exception
import dns.rdatatype
import dns.zone

from .store import normal_name


def load_domains(path):
    """Read the scope: one domain per line, with # comments."""
    domains = []
    for number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        text = line.partition("#")[0].strip()
        if not text:
            continue
        try:
            name = normal_name(text)
            if name.startswith("*."):
                raise ValueError("Use the domain without a wildcard")
        except ValueError as exc:
            raise ValueError(f"{path.name}:{number}: {exc}") from exc
        domains.append(name)
    if not domains:
        raise ValueError(f"{path.name}: add at least one domain, one per line")
    return tuple(dict.fromkeys(domains))


def rows(path):
    with path.open(encoding="utf-8-sig", newline="") as stream:
        if path.suffix.lower() == ".csv":
            reader = csv.DictReader(stream, strict=True)
            if not reader.fieldnames or len(set(reader.fieldnames)) != len(reader.fieldnames):
                raise ValueError("Missing or duplicate column headers")
            yield from reader
        elif path.suffix.lower() == ".json":
            records = json.load(stream)
            if isinstance(records, dict):
                pages = (records.get("result_info") or {}).get("total_pages", 1)
                if records.get("IsTruncated") or records.get("success") is False or pages > 1:
                    raise ValueError("Incomplete or unsuccessful export")
                records = records.get("ResourceRecordSets", records.get("result"))
            if not isinstance(records, list):
                raise ValueError("Expected a JSON array or DNS provider export")
            yield from records
        else:
            raise ValueError("Use a CSV or JSON inventory")


def load_table(path, ingest):
    source = path.name
    try:
        for index, row in enumerate(rows(path), 1):
            source = f"{path.name}#{index}"
            if not isinstance(row, dict) or None in row:
                raise ValueError("Invalid row or extra columns")
            ingest(row, source)
    except (ValueError, TypeError, csv.Error) as exc:
        raise ValueError(f"{source}: {exc}") from exc


def bind_zone(spec, importer):
    raw_zone, sep, filename = spec.partition("=")
    origin = normal_name(raw_zone)
    if not sep or not importer.zone_of(origin):
        raise ValueError("Use --zone ZONE=FILE with a zone covered by the domains file")
    path = Path(filename)
    try:
        zone = dns.zone.from_text(
            path.read_text(encoding="utf-8-sig"), origin=origin + ".",
            relativize=False, check_origin=False, allow_include=False,
            allow_directives={"$ORIGIN", "$TTL"},
        )
    except dns.exception.DNSException as exc:
        raise ValueError(f"{path.name}: invalid zone file: {exc}") from exc
    if not len(zone.nodes):
        raise ValueError(f"{path.name}: empty zone or wrong origin")
    importer.zone_files.append({"origin": origin, "file": path.name})
    for name, rdataset in zone.iterate_rdatasets():
        importer.dns({"fqdn": name.to_text(), "type": dns.rdatatype.to_text(rdataset.rdtype)},
                     path.name)


class ReportParser(HTMLParser):
    """Only read the embedded JSON. Never evaluate or render input HTML."""
    def __init__(self):
        super().__init__()
        self.data = []
        self.inside = False

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.inside = dict(attrs).get("id") == "evidence"

    def handle_data(self, data):
        if self.inside:
            self.data.append(data)

    def handle_endtag(self, tag):
        if tag == "script":
            self.inside = False


def saved_inventory(path, importer):
    if path.suffix.lower() == ".json":
        report = json.loads(path.read_text(encoding="utf-8"))
    else:
        parser = ReportParser()
        parser.feed(path.read_text(encoding="utf-8"))
        report = json.loads("".join(parser.data))
    dns_data = report["dns"]
    source = f"{path.name} @ {dns_data['end_utc']}"
    for name, queries in dns_data["queries"].items():
        for kind, response in queries.items():
            if response["answer"] and response["rcode"] == "NOERROR":
                typ = "OBSERVED_" + kind
            elif response["rcode"] == "NOERROR":
                typ = "NODATA_" + kind
            else:
                typ = response["rcode"]
            importer.dns({"fqdn": name, "type": typ}, source)
    source = f"{path.name} @ {report['tls']['end_utc']}"
    for c in report["tls"]["certificates"]:
        if not importer.zone_of(normal_name(c["hostname"])):
            continue
        ref = {"fqdn": c["hostname"], "cert_id": c["sha256"].replace(":", "").lower()}
        importer.certificate({**ref, "dns_names": c["dns_sans"], "issuer": c["issuer"],
                              "not_before": c["not_before"], "expiration_date": c["not_after"]}, source)
        importer.tls({**ref, "tls_version": c["protocol"], "cipher_suites": [c["cipher"]],
                      "complete": False}, source)
    importer.notes.append("The saved DNS and SSL report contains individual observations. "
                          "It cannot establish the full enabled configuration or deployment layer.")
