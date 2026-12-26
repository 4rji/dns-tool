"""Regression checks for the shared engine operating on local evidence."""
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import yaml

from dns_tool import PROFILES
from dns_tool.imports import bind_zone
from dns_tool.policy import FAIL, PASS, UNKNOWN, load_policy
from dns_tool.reports import assemble
from dns_tool.store import database, instant
from ssl_inventory import POLICY, SAMPLES
from ssl_inventory.__main__ import main
from ssl_inventory.evidence import Evidence


def run(*args):
    with redirect_stdout(io.StringIO()):
        return main(list(map(str, args)))


def select(report, fqdn, layer=None, port=None):
    matches = [r for r in report["results"] if r["fqdn"] == fqdn
               and (not layer or layer == r["layer"]) and (not port or port == r["port"])]
    if len(matches) != 1:
        raise AssertionError(f"Expected one {fqdn} record, got {len(matches)}")
    return matches[0]


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.db = database()
        self.addCleanup(self.db.close)
        self.loader = Evidence(self.db, ["example.test", "child.example.test"])
        self.policy = load_policy(POLICY)
        self.name = "portal.example.test"
        with (SAMPLES / "certs.csv").open(newline="", encoding="utf-8") as stream:
            self.cert = next(csv.DictReader(stream))
        self.tls = json.loads((SAMPLES / "tls.json").read_text())[1]

    def evaluate(self, record="A", **tls):
        if record is not None:
            self.loader.dns({"fqdn": self.name, "type": record}, "owner")
        self.loader.certificate(self.cert, "certificate")
        self.loader.tls({**self.tls, **tls}, "configuration")
        return assemble(self.loader, self.policy, instant("2026-12-17"), True)

    def test_complete_profiles_are_independent(self):
        row = select(self.evaluate(), self.name)
        self.assertEqual([row[p] for p in PROFILES], [PASS, FAIL])

    def test_no_export_never_passes(self):
        row = select(self.evaluate(record=None), self.name)
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)
        self.assertIn("DNS owner export", row["assessments"]["cnsa_1_0"]["missing"])

    def test_negative_queries_and_observations_do_not_confirm_registration(self):
        for typ in ("OBSERVED_A", "TIMEOUT", "NODATA", "NXDOMAIN", "SERVFAIL", ""):
            self.loader.dns({"fqdn": self.name, "type": typ}, "queries")
        row = select(self.evaluate(record=None), self.name)
        self.assertFalse(row["owner_in_export"])
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)

    def test_partial_or_incomplete_tls_never_passes(self):
        row = select(self.evaluate(complete=False), self.name)
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)

    def test_tls13_does_not_imply_key_exchange(self):
        row = select(self.evaluate(key_exchange=[]), self.name)
        self.assertIn("key exchange", row["assessments"]["cnsa_1_0"]["missing"])
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)

    def test_unknown_token_in_complete_list_is_a_gap(self):
        row = select(self.evaluate(key_exchange=["P-384", "UNKNOWN"]), self.name)
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)

    def test_missing_certificate_parameters_block_pass(self):
        del self.cert["key_size"]
        row = select(self.evaluate(), self.name)
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)
        self.assertIn("key size", row["assessments"]["cnsa_1_0"]["missing"])

    def test_violation_beats_missing_evidence(self):
        row = select(self.evaluate(record=None, complete=False,
                                   key_exchange=["P-384", "X25519"]), self.name)
        detail = row["assessments"]["cnsa_1_0"]
        self.assertEqual(detail["status"], FAIL)
        self.assertIn("Non-approved key exchange: X25519", detail["findings"])
        self.assertTrue(detail["missing"])

    def test_tls12_rule_does_not_allow_tls13_suite(self):
        row = select(self.evaluate(tls_version="TLS1.2"), self.name)
        self.assertIn("Non-approved cipher suite: TLS_AES_256_GCM_SHA384",
                      row["assessments"]["cnsa_1_0"]["findings"])

    def test_expiry_utc_boundary(self):
        self.cert["expiration_date"] = "2026-12-16T18:00:00-06:00"
        row = select(self.evaluate(), self.name)
        self.assertIn("Expired certificate", row["assessments"]["cnsa_1_0"]["findings"])
        self.assertEqual(row["cnsa_1_0"], FAIL)

    def test_expiry_warning_boundary(self):
        self.cert["expiration_date"] = "2027-01-16"
        row = select(self.evaluate(), self.name)
        self.assertEqual(row["cnsa_1_0"], PASS)
        self.assertIn("Certificate expires soon", row["assessments"]["cnsa_1_0"]["warnings"])

    def test_future_certificate_fails(self):
        self.cert["not_before"] = "2026-12-18"
        row = select(self.evaluate(), self.name)
        self.assertIn("Certificate not yet valid", row["assessments"]["cnsa_1_0"]["findings"])

    def test_wildcard_only_covers_one_label(self):
        self.cert["dns_names"] = "*.example.test"
        self.name = self.tls["fqdn"] = self.cert["fqdn"] = "www.child.example.test"
        row = select(self.evaluate(), self.name)
        self.assertEqual(row["zone"], "child.example.test")
        self.assertIn("Certificate SAN mismatch", row["assessments"]["cnsa_1_0"]["findings"])

    def test_port_and_layer_do_not_share_bindings(self):
        self.loader.tls({**self.tls, "port": 8443, "cert_id": ""}, "other-port")
        self.loader.tls({**self.tls, "layer": "origin", "cert_id": ""}, "other-layer")
        report = self.evaluate()
        for layer, port in (("origin", 443), ("direct", 8443)):
            row = select(report, self.name, layer, port)
            self.assertFalse(row["cert_id"])
            self.assertEqual(row["cnsa_1_0"], UNKNOWN)

    def test_ambiguous_leaf_is_unbound(self):
        self.loader.certificate({**self.cert, "cert_id": "another"}, "second")
        report = self.evaluate(cert_id="")
        matches = [r for r in report["results"] if r["fqdn"] == self.name]
        self.assertEqual(len(matches), 3)
        self.assertTrue(all(r["cnsa_1_0"] == UNKNOWN for r in matches))

    def test_conflicting_id_fails_loudly(self):
        self.loader.certificate(self.cert, "first")
        with self.assertRaisesRegex(ValueError, "Conflicting"):
            self.loader.certificate({**self.cert, "issuer": "different"}, "second")


class ImportAndReportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.out = self.folder / "report"

    @patch("socket.getaddrinfo", side_effect=AssertionError("No address lookups"))
    @patch("socket.socket", side_effect=AssertionError("No network sockets"))
    def test_offline_sample_and_all_outputs(self, _socket, _lookup):
        report = run("--sample", "--out", self.out)
        self.assertEqual(report, json.loads((self.out / "inventory.json").read_text()))
        with (self.out / "inventory.csv").open(newline="") as stream:
            rows = list(csv.DictReader(stream))
        self.assertEqual(len(rows), len(report["results"]))
        self.assertTrue(all(r["cnsa_1_0_recommendations"] and r["cnsa_2_0_recommendations"] for r in rows))
        with closing(sqlite3.connect(self.out / "inventory.sqlite")) as db:
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertFalse(db.execute("PRAGMA foreign_key_check").fetchall())
            self.assertEqual([json.loads(r[0]) for r in db.execute("SELECT report_json FROM results")],
                             report["results"])
            metadata = dict(db.execute("SELECT key,value_json FROM metadata"))
            self.assertEqual(json.loads(metadata["inputs"]), report["metadata"]["inputs"])
        self.assertIn("SYNTHETIC TEST DATA", (self.out / "index.html").read_text())
        self.assertEqual((self.out / "domains.txt").read_text(), "example.test\nexample.org\n")
        self.assertEqual(report["metadata"]["excluded_out_of_scope"], 1)
        self.assertEqual(report["metadata"]["coverage"]["example.test"]["delegations"], ["dev.example.test"])
        self.assertTrue(select(report, "_service._tcp.example.test")["owner_in_export"])

    def test_edge_origin_sans_and_deprecated_settings(self):
        report = run("--sample", "--out", self.out)
        edge = select(report, "shop.example.org", "edge")
        self.assertEqual(edge["provider"], "Cloudflare")
        self.assertIn("ECDSA P-256 certificate", edge["assessments"]["cnsa_1_0"]["findings"])
        origin = select(report, "shop.example.org", "origin")
        self.assertEqual([origin[p] for p in PROFILES], [FAIL, PASS])
        self.assertEqual(origin["key_algorithm"], "ML-DSA-87")
        self.assertFalse(select(report, "cdn.example.org", "origin")["cert_id"])
        self.assertEqual(select(report, "cdn.example.org", "origin")["cnsa_1_0"], UNKNOWN)
        self.assertEqual(select(report, "partial.example.test")["cnsa_1_0"], UNKNOWN)
        self.assertEqual(select(report, "portal.example.test")["cnsa_1_0"], PASS)
        legacy = select(report, "legacy.example.test")["assessments"]["cnsa_1_0"]
        for issue in ("RSA-2048 certificate", "Deprecated TLS version: TLS1.0",
                      "Non-approved cipher suite: TLS_RSA_WITH_AES_128_CBC_SHA",
                      "Non-approved key exchange: RSA-2048", "Expired certificate"):
            self.assertIn(issue, legacy["findings"])
        san = select(report, "www.dev.example.test")
        self.assertTrue(san["candidate_flags"])
        self.assertFalse(san["cert_id"])
        self.assertEqual(san["cnsa_1_0"], UNKNOWN)

    def test_policy_override_and_invalid_policy(self):
        data = yaml.safe_load(POLICY.read_text())
        data["expiry_warning_days"] = 5
        path = self.folder / "alternate.yaml"
        path.write_text(yaml.safe_dump(data))
        report = run("--sample", "--out", self.out, "--policy", path)
        self.assertFalse(select(report, "renew.example.test")["assessments"]["cnsa_1_0"]["warnings"])
        del data["profiles"]["cnsa_2_0"]
        path.write_text(yaml.safe_dump(data))
        with self.assertRaisesRegex(ValueError, "policy"):
            run("--sample", "--out", self.out, "--policy", path)
        self.assertEqual(report, json.loads((self.out / "inventory.json").read_text()))

    def test_route53_and_csv_scope(self):
        owners = self.folder / "owners.csv"
        owners.write_text("fqdn,type\nHost.Example.Test.,AAAA\nnotexample.test,A\n")
        zone = self.folder / "route53.json"
        zone.write_text(json.dumps({"ResourceRecordSets": [{"Name": "deep.sub.example.test.", "Type": "A"}]}))
        report = run("--domains", SAMPLES / "domains.txt", "--dns", owners, "--dns", zone, "--out", self.out)
        self.assertTrue(select(report, "host.example.test")["owner_in_export"])
        self.assertTrue(select(report, "deep.sub.example.test")["owner_in_export"])
        self.assertEqual(report["metadata"]["excluded_out_of_scope"], 1)
        self.assertTrue(all(r[p] == UNKNOWN for r in report["results"] for p in PROFILES))

    def test_truncated_export_and_include_are_rejected(self):
        zone = self.folder / "truncated.json"
        zone.write_text('{"IsTruncated": true, "ResourceRecordSets": []}')
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            run("--domains", SAMPLES / "domains.txt", "--dns", zone, "--out", self.out)
        with closing(database()) as db:
            file = self.folder / "bad.zone"
            file.write_text("$TTL 300\n@ A 192.0.2.1\n$INCLUDE other.zone\n")
            with self.assertRaisesRegex(ValueError, "invalid zone file"):
                bind_zone(f"example.test={file}", Evidence(db, ["example.test"]))
        self.assertFalse(self.out.exists())

    def test_output_escaping_and_raw_evidence(self):
        issuer = "=1+1<script>test()</script>"
        path = self.folder / "certs.json"
        path.write_text(json.dumps([{"fqdn": "example.test", "issuer": issuer}]))
        report = run("--domains", SAMPLES / "domains.txt", "--certs", path, "--out", self.out)
        self.assertEqual(select(report, "example.test")["issuer"], issuer)
        self.assertNotIn(issuer, (self.out / "index.html").read_text())
        self.assertIn("'" + issuer, (self.out / "inventory.csv").read_text())

    def test_unrelated_files_and_other_report_modes_are_preserved(self):
        self.out.mkdir()
        marker = self.out / "index.html"
        marker.write_text("keep")
        with self.assertRaisesRegex(ValueError, "destination"):
            run("--sample", "--out", self.out)
        self.assertEqual(marker.read_text(), "keep")
        location = self.folder / "demo"
        run("--sample", "--out", location)
        run("--sample", "--out", location)
        with self.assertRaisesRegex(ValueError, "destination"):
            run("--domains", SAMPLES / "domains.txt", "--out", location)
        self.assertEqual((location / "policy.yaml").read_bytes(), POLICY.read_bytes())

    def test_unknown_owner_and_missing_layer_prevent_pass(self):
        with closing(database()) as db:
            loader = Evidence(db, ["example.test"])
            loader.dns({"name": "portal.example.test", "type": "A"}, "export")
            with (SAMPLES / "certs.csv").open(newline="") as stream:
                cert = next(csv.DictReader(stream))
            tls = json.loads((SAMPLES / "tls.json").read_text())[1]
            loader.certificate({**cert, "layer": ""}, "leaf")
            loader.tls({**tls, "layer": ""}, "settings")
            report = assemble(loader, load_policy(POLICY), instant("2026-12-17"), True)
        row = select(report, "portal.example.test")
        self.assertEqual(row["cnsa_1_0"], UNKNOWN)
        self.assertIn("deployment layer", row["assessments"]["cnsa_1_0"]["missing"])
        self.assertEqual(select(report, "example.test")["cnsa_1_0"], UNKNOWN)
