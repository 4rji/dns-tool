"""hosts.csv and findings.md: what people read after a scan."""
import csv
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cnsa_scan import summary
from cnsa_scan.discover import Discovery
from tests.loopback import DNS

NOW = datetime(2026, 12, 17, 12, tzinfo=timezone.utc)


def name(*classes, rcode="NOERROR", cdn=None, sources=("ct:crt.sh",), **records):
    return {"sources": set(sources), "export": set(), "proxied": bool(cdn), "cdn": cdn, "rcode": rcode,
            "records": records, "classes": list(classes)}


def service(fqdn, port=443, versions=("TLS1.2", "TLS1.3"), names=None, days=80, ip="8.8.8.8", layer="direct"):
    leaf = {"fqdn": fqdn, "layer": layer, "port": port, "dns_names": names or [fqdn], "key_algorithm": "RSA",
            "key_size": 2048, "curve": "", "issuer": "CN=R11,O=Let's Encrypt,C=US", "cert_id": "aa",
            "expiration_date": (NOW + timedelta(days=days)).isoformat().replace("+00:00", "Z")}
    return {"fqdn": fqdn, "ip": ip, "port": port, "layer": layer, "errors": [], "certs": [leaf],
            "tls": [{"fqdn": fqdn, "port": port, "layer": layer, "tls_version": v} for v in versions]}


def silent(fqdn, port=443):
    return {"fqdn": fqdn, "ip": "8.8.8.8", "port": port, "layer": "direct", "errors": ["handshake: timed out"],
            "certs": [], "tls": []}


def taken(fqdn, ip="8.8.8.8", names=("app.other.net",), days=40):
    cert = {**service(fqdn, names=list(names), days=days)["certs"][0], "ip": ip, "seen": "2026-12-17T12:00:00Z"}
    return {"fqdn": fqdn, "ip": ip, "port": 443, "layer": "direct", "errors": [], "certs": [], "tls": [],
            "third_party": cert}


class SummaryTest(unittest.TestCase):
    def rows(self, names, results=(), **options):
        self.found = Discovery(("example.com", "example.org"), ["127.0.0.1"], log=lambda *_: None)
        self.found.names = names
        rows = summary.hosts(self.found, results, now=NOW, **options)
        return {row["hostname"]: row for row in rows}


class HostsTest(SummaryTest):
    def test_state_of_every_kind_of_name(self):
        address = {"A": ["8.8.8.8"]}
        rows = self.rows({
            "tls.example.com": name(**address), "silent.example.com": name(**address),
            "closed.example.com": name(**address), "taken.example.com": name(**address),
            "broken.example.com": name("dangling_cname", CNAME=["deleted.example.net"]),
            "dead.example.com": name("dead", rcode="NXDOMAIN"), "office.example.com": name(A=["10.0.0.5"]),
            "empty.example.com": name(MX=["mx.example.net"]), "lost.example.com": name(rcode="SERVFAIL"),
            "*.example.com": {"sources": {"ct:crt.sh:wildcard"}, "export": set(), "proxied": False},
        }, [service("tls.example.com"), silent("silent.example.com"), taken("taken.example.com")])
        self.assertEqual({n.split(".")[0]: row["state"] for n, row in rows.items()}, {
            "tls": "live, TLS", "silent": "live, TLS handshake fails", "closed": "live, no TLS",
            "taken": "address used by another organization", "broken": "broken alias", "dead": "no longer exists",
            "office": "private address", "empty": "exists, no address", "lost": "no DNS answer",
            "*": "certificate wildcard"})

    def test_internal_addresses_are_normal_seen_from_inside(self):
        rows = self.rows({"office.example.com": name(A=["10.0.0.5"])}, [service("office.example.com")], external=False)
        self.assertEqual(rows["office.example.com"]["state"], "live, TLS")

    def test_certificate_and_tls_columns(self):
        row = self.rows({"a.example.com": name(A=["8.8.8.8"])}, [
            service("a.example.com", 8443, ("TLS1.0", "TLS1.2"), days=400),
            service("a.example.com", 443, ("TLS1.2",), ["*.example.com"], 3)])["a.example.com"]
        self.assertEqual((row["domain"], row["tls_ports"], row["tls_versions"], row["legacy_tls"]),
                         ("example.com", "443 8443", "TLS1.0 TLS1.2", "yes"))
        self.assertEqual((row["key"], row["expires"], row["days_to_expiry"], row["certificate_covers_name"]),
                         ("RSA 2048", "2026-12-20", 3, "yes"))

    def test_certificate_for_another_name(self):
        rows = self.rows({"a.b.example.com": name(A=["8.8.8.8"])}, [service("a.b.example.com", names=["*.example.com"])])
        self.assertEqual(rows["a.b.example.com"]["certificate_covers_name"], "no")

    def test_the_server_behind_a_cdn_does_not_replace_what_the_public_sees(self):
        rows = self.rows({"a.example.com": name(cdn="Cloudflare", A=["104.16.1.1"])}, [
            service("a.example.com", days=50, layer="edge"),
            service("a.example.com", versions=("TLS1.0",), days=5, layer="origin")])
        self.assertEqual((rows["a.example.com"]["days_to_expiry"], rows["a.example.com"]["legacy_tls"]), (50, ""))

    def test_change_since_the_previous_scan(self):
        names = {n + ".example.com": name("dead", rcode="NXDOMAIN") for n in ("same", "moved", "fresh")}
        before = {"same.example.com": "no longer exists", "moved.example.com": "live, TLS"}
        rows = self.rows(names, previous=before)
        self.assertEqual([rows[n + ".example.com"]["change_since_previous_scan"] for n in ("same", "moved", "fresh")],
                         ["", "was: live, TLS", "new"])
        self.assertEqual({r["change_since_previous_scan"] for r in self.rows(names).values()}, {""})

    def test_hosting_comes_from_the_most_specific_published_range(self):
        ranges = summary.parse_ranges({
            "AWS": [{"ip_prefix": "3.0.0.0/9", "region": "GLOBAL"}, {"ip_prefix": "3.5.0.0/16", "region": "us-east-1"}],
            "Google Cloud": [{"ipv6Prefix": "2600:1900::/35", "scope": "x"}, {"ipv4Prefix": "34.1.0.0/16", "scope": "eu"}]})
        rows = self.rows({"a.example.com": name(A=["3.5.1.1"]), "b.example.com": name(A=["34.1.2.3"]),
                          "c.example.com": name(A=["9.9.9.9"]), "d.example.com": name(cdn="Cloudflare", A=["104.16.1.1"])},
                         ranges=ranges)
        self.assertEqual([(rows[n + ".example.com"]["hosting"], rows[n + ".example.com"]["region"]) for n in "abcd"],
                         [("AWS", "us-east-1"), ("Google Cloud", "eu"), ("", ""), ("Cloudflare", "")])

    def test_rows_follow_the_domains_file_and_the_file_opens_safely_in_a_spreadsheet(self):
        rows = self.rows({"z.example.org": name(), "b.example.com": name(), "example.com": name(),
                          "-a.example.com": name()})
        self.assertEqual(list(rows), ["example.com", "-a.example.com", "b.example.com", "z.example.org"])
        with tempfile.TemporaryDirectory() as folder:
            summary.write_hosts(list(rows.values()), Path(folder) / "hosts.csv")
            with open(Path(folder) / "hosts.csv", encoding="utf-8", newline="") as stream:
                self.assertEqual([r["hostname"] for r in csv.DictReader(stream)][1], "'-a.example.com")


class FindingsTest(SummaryTest):
    def text(self, names, results=(), mail=None, counts=None, **options):
        rows = self.rows(names, results, **options)
        return summary.findings(list(rows.values()), results, self.found, {
            "started": NOW, "finished": NOW + timedelta(minutes=50), "ports": "443,8443", "mail": mail or {},
            "counts": counts or {}, "external": options.get("external", True), "previous": options.get("previous")})

    def test_addresses_of_other_organizations_come_first(self):
        text = self.text({"a.example.com": name(A=["8.8.8.8"]), "old.example.com": name("dangling_cname", CNAME=["x.example.net"])},
                         [taken("a.example.com", names=["app.other.net", "*.other.net"], days=-9)])
        self.assertIn("## 1. Hosts that answer with another organization's certificate (1)", text)
        self.assertIn("| `a.example.com` | 8.8.8.8 | app.other.net | 2026-12-08 (expired) |", text)
        self.assertIn("## 2. Broken aliases (1)\n", text)
        self.assertLess(text.index("another organization's certificate"), text.index("## 1."))

    def test_name_servers_that_give_away_the_zone(self):
        rows = list(self.rows({"a.example.com": name(A=["8.8.8.8"])}).values())
        scan = {"started": NOW, "finished": NOW, "ports": "443", "mail": {}, "counts": {}, "external": True, "previous": None}
        self.assertNotIn("AXFR", summary.findings(rows, [], self.found, scan))
        row = {"zone": "example.com", "address": "8.8.8.8", "detail": ""}
        self.found.transfers = [{**row, "server": "ns1.example.com", "result": "refused", "names": 0}]
        text = summary.findings(rows, [], self.found, scan)
        self.assertNotIn("give away the whole zone", text)
        self.assertIn("once per zone and name server: 1 refused.", text)
        self.found.transfers.append({**row, "server": "ns2.example.com", "result": "open", "names": 12})
        text = summary.findings(rows, [], self.found, scan)
        self.assertIn("## 1. Name servers that give away the whole zone (1)", text)
        self.assertIn("| `example.com` | ns2.example.com | 8.8.8.8 | 12 |", text)
        self.assertIn("once per zone and name server: 1 open, 1 refused.", text)

    def test_sections_without_cases_are_left_out(self):
        text = self.text({"a.example.com": name(A=["8.8.8.8"])}, [service("a.example.com")])
        self.assertNotIn("## 1.", text)
        self.assertIn("1 name, 1 with an address and 1 TLS service.", text)
        self.assertIn("The page counts fewer names because it leaves out those without a DNS record to assess.", text)

    def test_fixed_addresses_without_service_exclude_aliases(self):
        text = self.text({"a.example.com": name(A=["8.8.8.8"]), "b.example.org": name(A=["8.8.8.8"]),
                          "lb.example.com": name(A=["8.8.8.8"], CNAME=["lb.example.net"])}, [silent("b.example.org")])
        self.assertIn("Fixed addresses without a usable service (2)", text)
        self.assertIn("- **example.com** (1): `a.example.com`\n- **example.org** (1): `b.example.org`", text)

    def test_fixed_addresses_that_answer_without_tls_are_marked(self):
        web = {"fqdn": "a.example.com", "port": 80, "url": "http://a.example.com/", "status": 200, "layer": "direct",
               "title": "Old shop", "software": []}
        rows = self.rows({"a.example.com": name(A=["8.8.8.8"]), "b.example.com": name(A=["8.8.8.8"])}, services=[web])
        self.assertEqual([(r["web_ports"], r["web_title"], r["state"]) for r in rows.values()],
                         [("80", "Old shop", "live, no TLS"), ("", "", "live, no TLS")])
        text = summary.findings(list(rows.values()), [], self.found, {"started": NOW, "finished": NOW, "ports": "443", "mail": {},
                                "counts": {}, "external": True, "previous": None, "web": 1})
        self.assertIn("(2): `a.example.com` (answers over plain HTTP), `b.example.com`\n", text)
        self.assertIn("The home page of 1 web service was opened once", text)

    def test_certificates_close_to_expiry_or_for_another_name(self):
        address = {"A": ["8.8.8.8"]}
        text = self.text({n + ".example.com": name(**address) for n in ("late", "fine", "gone", "wrong")}, [
            service("late.example.com", days=14.2), service("fine.example.com", days=15.5),
            service("gone.example.com", days=-1), service("wrong.example.com", names=["other.example.com"])])
        self.assertIn("Certificates expired or about to expire (2)", text)
        self.assertIn("| `gone.example.com` | 2026-12-16 (expired) | Let's Encrypt |\n"
                      "| `late.example.com` | 2026-12-31 | Let's Encrypt |", text)
        self.assertIn("Certificates that do not cover their hostname (1)", text)

    def test_old_versions_are_counted_per_service_and_domain(self):
        text = self.text({"a.example.com": name(A=["8.8.8.8"]), "b.example.org": name(A=["8.8.8.8"])}, [
            service("a.example.com", 443, ("TLS1.0", "TLS1.2")), service("a.example.com", 8443, ("TLS1.1", "TLS1.2")),
            service("b.example.org")])
        self.assertIn("Services that accept TLS 1.1 or older (2 of 3)", text)
        self.assertIn("| `example.com` | 2 | 2 |\n| `example.org` | 1 | 0 |", text)

    def test_mail_is_listed_when_something_is_missing(self):
        fine = {"mx": "yes", "spf": "ends in -all", "dmarc": "reject", "caa": "yes"}
        self.assertNotIn("Mail", self.text({}, mail={"example.com": fine}))
        text = self.text({}, mail={"example.com": fine, "example.org": {**fine, "dmarc": "missing"}})
        self.assertIn("| `example.org` | yes | ends in -all | missing | yes |", text)
        self.assertNotIn("broken", text)
        text = self.text({}, mail={"example.com": {**fine, "spf": "broken: a.example.net has no SPF record"}})
        self.assertIn("**Action:** fix the broken SPF records first", text)

    def test_internal_addresses_are_listed_only_from_outside(self):
        names = {"office.example.com": name(A=["10.0.0.5"])}
        self.assertIn("`office.example.com` (10.0.0.5)", self.text(names))
        self.assertNotIn("10.0.0.5", self.text(names, external=False))

    def test_notes_child_zones_and_changes_are_told(self):
        names = {"lab.example.com": name("delegation", NS=["ns.example.net"]), "a.example.com": name()}
        found = self.text(names, previous={"a.example.com": "live, TLS"})
        self.assertIn("`lab.example.com`", found)
        self.assertIn("1 new name and 1 with a different state", found)
        self.found.notes.append("crt.sh unavailable for example.com; CT coverage incomplete")
        self.assertIn("- crt.sh unavailable for example.com; CT coverage incomplete", summary.findings(
            [], [], self.found, {"started": NOW, "finished": NOW, "ports": "443", "mail": {}, "counts": {},
                                 "external": True, "previous": None}))

    def test_cnsa_totals_come_from_the_page(self):
        counts = {"cnsa_1_0": {"NON-COMPLIANT": 4, "UNKNOWN": 5, "COMPLIANT": 1},
                  "cnsa_2_0": {"NON-COMPLIANT": 5, "UNKNOWN": 5, "COMPLIANT": 0}}
        text = self.text({"a.example.com": name(A=["8.8.8.8"])}, [service("a.example.com")], counts=counts)
        self.assertIn("| CNSA 1.0 | 4 | 5 | 1 |\n| CNSA 2.0 | 5 | 5 | 0 |", text)


class MailTest(unittest.TestCase):
    def mail(self, spf=None, dmarc=None, **extra):
        table = {"example.com": {"NS": ["ns.example.com."], **extra}, "_spf.example.net": {"TXT": ['"v=spf1 ip4:8.8.8.8 -all"']},
                 "nospf.example.net": {"TXT": ['"something else"']}}
        if spf:
            table["example.com"]["TXT"] = ['"unrelated"', *spf]
        if dmarc:
            table["_dmarc.example.com"] = {"TXT": [dmarc]}
        self.dns = self.enterContext(DNS(table))
        return self.dns.discovery("example.com").mail()["example.com"]

    def test_nothing_published(self):
        self.assertEqual(self.mail(), {"mx": "no", "spf": "missing", "dmarc": "missing", "caa": "no"})

    def test_everything_published(self):
        self.assertEqual(self.mail(['"v=spf1 include:_spf.example.net " "~all"'], '"v=DMARC1; p=quarantine; rua=mailto:a@b.c"',
                                   MX=["10 mx.example.net."], CAA=['0 issue "ca.example"']),
                         {"mx": "yes", "spf": "ends in ~all", "dmarc": "quarantine", "caa": "yes"})

    def test_broken_spf(self):
        for target in ("gone.example.net", "nospf.example.net"):
            self.assertEqual(self.mail([f'"v=spf1 include:{target} -all"'])["spf"],
                             f"broken: {target} has no SPF record")
        self.assertEqual(self.mail(['"v=spf1 -all"', '"v=spf1 mx -all"'])["spf"], "broken: more than one record")

    def test_a_lookup_without_answer_is_not_reported_as_missing(self):
        table = {"example.com": {"NS": ["ns.example.com."]}}
        server = self.enterContext(DNS(table))
        server.drop["_dmarc.example.com", "TXT"] = 99
        self.assertEqual(server.discovery("example.com", timeout=0.3).mail()["example.com"]["dmarc"], "not checked")


if __name__ == "__main__":
    unittest.main()
