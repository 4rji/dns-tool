"""The whole command against loopback servers: one run, one folder with everything."""
import contextlib
import csv
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import dns.rcode

from cnsa_scan import __main__ as command
from cnsa_scan import discover
from tests.loopback import DNS, TLS, Site, Transfers, Web, certificate

NAMES = {
    "example.com": {"NS": ["ns.example.com."]},
    "ns.example.com": {"A": ["127.0.0.1"]},
    "lab.example.com": {"NS": ["ns.example.com."]},
    "own.lab.example.com": {"A": ["127.0.0.1"]},
    "taken.example.com": {"A": ["127.0.0.2"]},
    "seen-later.example.com": {"A": ["127.0.0.1"]},
    "only-a-redirect.example.com": {"A": ["127.0.0.1"]},
    "remembered.example.com": {"CNAME": ["deleted.example.net."]},
    "payroll.lab.example.com": {"CNAME": ["deleted.example.net."]},
}
CERTIFICATES = {"%.example.com": "host.lab.example.com\ntaken.example.com", "%.lab.example.com": "own.lab.example.com"}


class CommandTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.folder / "domains.txt").write_text("example.com\n", encoding="utf-8")
        (self.folder / "notes.txt").write_text("# comment\nName matches, not scanned: example.net.\n", encoding="utf-8")
        (self.folder / "words.txt").write_text("payroll\n", encoding="utf-8")
        self.dns = self.enterContext(DNS(NAMES))
        # The certificate of the first host names another one that no source knew.
        self.own = self.enterContext(TLS("127.0.0.1", pem=certificate(
            self.folder, ["own.lab.example.com", "seen-later.example.com"])))
        self.taken = self.enterContext(TLS("127.0.0.2", self.own.port, certificate(self.folder, ["app.other.net"])))
        crtsh = self.enterContext(Web(lambda q: [{"name_value": CERTIFICATES.get(q["q"], "")}]))
        certspotter = self.enterContext(Web(lambda q: [] if "after" in q else [{"id": "9", "dns_names": []}]))
        clouds = self.enterContext(Web(lambda q: {"prefixes": [{"ip_prefix": "127.0.0.2/32", "region": "here"}]}))
        for target, value in ((discover, {"CRTSH": crtsh.url, "CERTSPOTTER": certspotter.url, "public": lambda ip: True}),
                              (command.summary, {"CLOUDS": {"AWS": clouds.url}}),
                              (command, {"OUTPUT": self.folder / "output", "DEFAULT_DOMAINS": self.folder / "domains.txt",
                                         "DEFAULT_WORDS": self.folder / "words.txt", "Discovery": self.discovery})):
            self.enterContext(mock.patch.multiple(target, **value))
        self.crtsh, self.certspotter = crtsh, certspotter

    def discovery(self, domains, resolvers, *options):
        found = discover.Discovery(domains, ["127.0.0.1"], *options)
        found.resolver.port = self.dns.port
        return found

    def run_command(self, *options):
        with contextlib.redirect_stdout(io.StringIO()) as self.console, contextlib.redirect_stderr(io.StringIO()):
            command.main(["--ports", str(self.own.port), "--timeout", "3", "--no-subfinder", *options])
        return max((self.folder / "output").iterdir())

    @staticmethod
    def rows(folder):
        with open(folder / "hosts.csv", encoding="utf-8", newline="") as stream:
            return {row["hostname"]: row for row in csv.DictReader(stream)}

    def test_one_command_leaves_everything_in_one_folder(self):
        out = self.run_command()
        self.assertEqual(sorted(p.name for p in out.iterdir()), [
            "certs.json", "discovery.json", "dns.json", "domains.discovered.txt", "findings.md", "hosts.csv", "index.html",
            "inventory.csv", "inventory.json", "inventory.sqlite", "third-party-addresses.json", "tls.json"])
        self.assertIn(str(out / "findings.md"), self.console.getvalue())

    def test_another_organization_is_reported_everywhere_and_left_alone(self):
        out = self.run_command()
        self.assertEqual([(t["fqdn"], t["ip"], t["dns_names"]) for t in
                          json.loads((out / "third-party-addresses.json").read_text())],
                         [("taken.example.com", "127.0.0.2", ["app.other.net"])])
        row = self.rows(out)["taken.example.com"]
        self.assertEqual((row["state"], row["third_party_certificate_names"], row["hosting"], row["region"]),
                         ("address used by another organization", "app.other.net", "AWS", "here"))
        self.assertIn("| `taken.example.com` | 127.0.0.2 | app.other.net |", (out / "findings.md").read_text())
        self.assertIn("1 host answers with another organization", (out / "index.html").read_text())
        self.assertIn("WARNING: 1 host answers with another organization", self.console.getvalue())
        self.assertIn("third_party_address", json.loads(
            (out / "discovery.json").read_text())["names"]["taken.example.com"]["classes"])
        self.assertNotIn("other.net", (out / "certs.json").read_text() + (out / "tls.json").read_text())
        self.assertIn("other.net", (out / "domains.discovered.txt").read_text())
        self.assertEqual(self.taken.connections, 2)

    def test_child_zones_are_searched_and_names_seen_in_certificates_are_scanned(self):
        rows = self.rows(self.run_command())
        self.assertEqual(rows["own.lab.example.com"]["state"], "live, TLS")      # only the child zone's log has it
        self.assertEqual(rows["seen-later.example.com"]["state"], "live, TLS")   # only the first certificate has it
        self.assertNotIn("payroll.lab.example.com", rows)

    def test_the_word_list_reaches_the_child_zones(self):
        self.assertEqual(self.rows(self.run_command("--wordlist"))["payroll.lab.example.com"]["state"], "broken alias")

    def test_zone_transfers_are_requested_only_with_the_option(self):
        zone = [("example.com", "NS", "ns.example.com."), ("remembered.example.com", "CNAME", "deleted.example.net.")]
        with Transfers(self.dns.port, lambda name: zone if name == "example.com" else dns.rcode.REFUSED) as server:
            self.assertNotIn("AXFR", (self.run_command() / "findings.md").read_text())
            self.assertEqual(server.asked, [])
            out = self.run_command("--axfr", "--out", str(self.folder / "output" / "with-axfr"))
        self.assertEqual(sorted(server.asked), [("example.com", "AXFR"), ("lab.example.com", "AXFR")])
        self.assertEqual({t["zone"]: t["result"] for t in json.loads((out / "discovery.json").read_text())["zone_transfers"]},
                         {"example.com": "open", "lab.example.com": "refused"})
        self.assertIn("Name servers that give away the whole zone (1)", (out / "findings.md").read_text())
        self.assertEqual(self.rows(out)["remembered.example.com"]["sources"], "axfr:ns.example.com")

    def test_the_next_scan_starts_from_the_last_one(self):
        first = self.run_command()
        text = (first / "hosts.csv").read_text().replace("host.lab.example.com", "remembered.example.com")
        first = first.rename(first.with_name("20200101T000000Z"))
        (first / "hosts.csv").write_text(text.replace('"live, TLS"', "broken alias"), encoding="utf-8")
        other = self.folder / "output" / "scan-of-something-elseZ"
        other.mkdir()
        (other / "hosts.csv").write_text("hostname,state\nwrong.example.com,broken alias\n", encoding="utf-8")
        rows = self.rows(self.run_command_after(first))
        self.assertNotIn("wrong.example.com", rows)
        self.assertEqual(rows["remembered.example.com"]["sources"], "previous-scan")
        self.assertEqual(rows["own.lab.example.com"]["change_since_previous_scan"], "was: broken alias")
        self.assertEqual(rows["host.lab.example.com"]["change_since_previous_scan"], "new")
        self.assertEqual([q.get("after") for q in self.certspotter.asked], [None, "9"])

    def run_command_after(self, *known):
        self.run_command()
        return next(p for p in (self.folder / "output").glob("2*Z") if p not in known)

    def test_one_odd_server_does_not_cost_the_scan(self):
        stock = command.scan_one

        def scan_one(target, *rest):
            if target.fqdn == "own.lab.example.com":
                raise RuntimeError("odd answer")
            return stock(target, *rest)

        with mock.patch.object(command, "scan_one", scan_one):
            out = self.run_command()
        self.assertEqual(self.rows(out)["own.lab.example.com"]["state"], "live, TLS handshake fails")
        self.assertEqual(self.rows(out)["taken.example.com"]["state"], "address used by another organization")
        self.assertIn("RuntimeError: odd answer", (out / "discovery.json").read_text())

    def test_a_certificate_with_an_invalid_name_does_not_stop_the_report(self):
        odd = certificate(self.folder, ["odd.example.com", "My Appliance"])
        with TLS("127.0.0.4", self.own.port, odd):
            self.dns.table = {**NAMES, "odd.example.com": {"A": ["127.0.0.4"]}, "www.example.com": {"A": ["127.0.0.4"]}}
            out = self.run_command()
        self.assertEqual(self.rows(out)["www.example.com"]["certificate_covers_name"], "no")
        self.assertIn("www.example.com", (out / "index.html").read_text())

    def test_findings_are_written_even_if_the_page_fails(self):
        with mock.patch.object(command, "assess", side_effect=ValueError("certs.json#1: unreadable")):
            out = self.run_command()
        self.assertIn("- index.html is missing: certs.json#1: unreadable", (out / "findings.md").read_text())
        self.assertIn("own.lab.example.com", self.rows(out))

    def test_servers_behind_a_cdn_can_be_given_by_hand(self):
        (self.folder / "origins.txt").write_text(f"behind.example.com=127.0.0.1:{self.own.port}  # real server\n"
                                                 f"elsewhere.example.net=127.0.0.2:{self.own.port}\n", encoding="utf-8")
        out = self.run_command("--origins", str(self.folder / "origins.txt"))
        self.assertEqual({(t["fqdn"], t["layer"]) for t in json.loads((out / "tls.json").read_text())
                          if t["layer"] == "origin"}, {("behind.example.com", "origin")})
        self.assertIn(f"`behind.example.com:{self.own.port} (origin)`", (out / "findings.md").read_text())

    def test_notes_of_the_user_reach_the_report(self):
        out = self.run_command()
        for file in ("findings.md", "index.html"):
            self.assertIn("Name matches, not scanned: example.net.", (out / file).read_text())
            self.assertNotIn("# comment", (out / file).read_text())

    def test_discovery_only_touches_no_host(self):
        out = self.run_command("--no-tls")
        self.assertEqual((self.own.connections, self.taken.connections), (0, 0))
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["discovery.json", "dns.json", "domains.discovered.txt"])
        self.assertIn("own.lab.example.com", json.loads((out / "discovery.json").read_text())["names"])

    def web_sites(self):
        """An own site with and without TLS, and the same ports on the address that somebody else has now."""
        own = certificate(self.folder, ["own.lab.example.com", "seen-later.example.com"])
        page = b'<title>=Own &amp; mine</title><meta name="generator" content="WordPress 6.4.2">'
        self.secure = self.enterContext(Site({"/": (200, [("Server", "nginx/1.24.0")], page)}, pem=own))
        self.plain = self.enterContext(Site({"/": (301, [("Location", "https://only-a-redirect.example.com/")], b"")}))
        self.theirs = [self.enterContext(Site({"/": (200, [], b"theirs")}, "127.0.0.2", site.port, pem)) for site, pem in (
            (self.secure, certificate(self.folder, ["app.other.net"])), (self.plain, None))]
        return "--ports", str(self.secure.port), "--http-ports", str(self.plain.port)

    def test_the_web_fingerprint_joins_the_full_scan(self):
        out = self.run_command("--fingerprint", *self.web_sites())
        rows = self.rows(out)
        row = rows["own.lab.example.com"]
        self.assertEqual((row["web_title"], row["web_software"]), ("'=Own & mine", "WordPress 6.4.2 | PHP | nginx 1.24.0"))
        self.assertEqual(set(row["web_ports"].split()), {str(self.secure.port), str(self.plain.port)})
        self.assertEqual(rows["only-a-redirect.example.com"]["sources"], "redirect")  # nothing else names it, and it is scanned too
        self.assertEqual(rows["only-a-redirect.example.com"]["state"], "live, TLS")
        self.assertEqual([site.asked for site in self.theirs], [[], []])
        self.assertEqual(rows["taken.example.com"]["web_software"], "")
        self.assertIn("web services was opened once", (out / "findings.md").read_text())
        self.assertLessEqual({"web.json", "web.csv", "web.html", "index.html", "findings.md"}, {p.name for p in out.iterdir()})

    def test_only_the_fingerprint(self):
        previous = self.folder / "output" / "20200101T000000Z"
        previous.mkdir(parents=True)
        (previous / "hosts.csv").write_text("hostname,state\nown.lab.example.com,x\ntaken.example.com,x\n", encoding="utf-8")
        self.run_command("--fingerprint-only", *self.web_sites())
        out, = (self.folder / "output").glob("*-fp")
        self.assertEqual(sorted(p.name for p in out.iterdir()), ["web.csv", "web.html", "web.json"])
        self.assertEqual((self.crtsh.asked, self.certspotter.asked), ([], []))
        data = json.loads((out / "web.json").read_text())
        self.assertEqual({(s["fqdn"], s["status"]) for s in data["services"]}, {
            ("own.lab.example.com", 200), ("own.lab.example.com", 301),
            ("only-a-redirect.example.com", 200), ("only-a-redirect.example.com", 301)})
        self.assertEqual([(o["fqdn"], o["other_owner"]) for o in data["other_organizations"]], [("taken.example.com", ["app.other.net"])])
        self.assertEqual([site.asked for site in self.theirs], [[], []])
        self.assertEqual(command.latest(True), previous / "hosts.csv")  # the next scan does not start from here
        self.assertIn(str(out / "web.html"), self.console.getvalue())

    def test_no_page_is_opened_without_the_option_or_without_touching_hosts(self):
        ports = self.web_sites()
        out = self.run_command("--fingerprint", "--no-tls", *ports, "--out", str(self.folder / "output" / "names"))
        self.assertEqual([p.name for p in out.glob("web.*")], [])
        self.run_command("--fingerprint", *ports, "--no-fingerprint")
        self.assertEqual((self.secure.asked, self.plain.asked), ([], []))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            command.arguments(["--fingerprint-only", "--no-tls"])

    def test_a_site_that_makes_up_names_does_not_keep_the_scan_going(self):
        def another(handler):
            handler.send_response(302)
            handler.send_header("Location", f"http://n{len(site.asked)}.any.example.com/")
            handler.end_headers()

        self.dns.table = {"example.com": {"A": ["127.0.0.1"]}, "*.any.example.com": {"A": ["127.0.0.1"]}}
        with Site(another) as site:
            self.run_command("--fingerprint-only", "--http-ports", str(site.port))
            self.assertLess(len(site.asked), 5)

    def test_a_mistake_in_the_options_stops_before_the_scan(self):
        with self.assertRaises((SystemExit, ValueError)):
            self.run_command("--fingerprint", "--http-ports", "eighty")
        self.assertEqual((self.crtsh.asked, self.own.connections), ([], 0))

    def test_a_mistake_in_the_signatures_stops_before_the_scan(self):
        with mock.patch.object(command.web, "Signatures", side_effect=ValueError("web.yaml: Mine: wrong")), \
                self.assertRaisesRegex(SystemExit, "Mine: wrong"):
            self.run_command("--fingerprint")
        self.assertEqual((self.crtsh.asked, self.own.connections), ([], 0))

    def test_the_report_does_not_depend_on_the_web_page(self):
        with mock.patch.object(command.web, "write", side_effect=ValueError("no room")):
            out = self.run_command("--fingerprint", *self.web_sites())
        self.assertIn("- web.html is missing: no room", (out / "findings.md").read_text())
        self.assertIn("WordPress 6.4.2", self.rows(out)["own.lab.example.com"]["web_software"])

    def test_a_folder_can_be_chosen(self):
        self.run_command("--out", str(self.folder / "output" / "mine"))
        self.assertTrue((self.folder / "output" / "mine" / "findings.md").exists())


if __name__ == "__main__":
    unittest.main()
