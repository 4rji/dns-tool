"""summary_builder.py: every finding of the scan reaches the page and is marked with its reason."""
import csv
import html
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOSTS = ("domain hostname state change_since_previous_scan addresses alias hosting region cdn tls_ports tls_versions "
         "legacy_tls key issuer expires days_to_expiry certificate_covers_name third_party_certificate_names sources").split()
SERVICE = ("fqdn zone port provider key_algorithm key_size curve issuer expiration_date tls_version cipher_suites "
           "key_exchange cnsa_1_0 cnsa_2_0").split()
CLEAN = "# External DNS and TLS exposure: findings\n\n## 1. CNSA\n\n## Notes\n\n- none\n"


class DashboardTest(unittest.TestCase):
    def build(self, findings=CLEAN, hosts=(), services=(), domains=("example.com", "example.org"), web=None):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            (work / "domains.txt").write_text("\n".join(domains) + "\n")
            (work / "findings.md").write_text(findings)
            if web is not None:
                (work / "web.json").write_text(json.dumps({"services": web}))
            for name, fields, rows in (("hosts.csv", HOSTS, [self.host("example.com"), *hosts]), ("inventory.csv", SERVICE, services)):
                with (work / name).open("w", newline="") as stream:
                    writer = csv.DictWriter(stream, fields, restval="")
                    writer.writeheader()
                    writer.writerows(rows)
            done = subprocess.run([sys.executable, "-B", str(ROOT / "summary_builder.py"), str(work), "--domains",
                                   str(work / "domains.txt"), "--out", str(work / "page")], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.errors = done.stderr
            return (work / "page" / "index.html").read_text()

    @staticmethod
    def reasons(page, table):
        """Text of the "?" of each red domain in one table of the overview."""
        start = page.index("<h2>" + table)
        rows = re.findall(r"<tr[ >].*?</tr>", page[start:page.index("</table>", start)], re.S)
        found = {}
        for row in rows:
            why = re.search(r'<td class="dn attn">.*?data-title="([^"]*)" data-why="([^"]*)"', row, re.S)
            if why:
                found[why[1]] = html.unescape(why[2])
        return found

    @staticmethod
    def host(name, state="live, TLS", alias="", domain="example.com"):
        return {"domain": domain, "hostname": name, "state": state, "addresses": "8.8.8.8", "alias": alias, "sources": "ct:crt.sh"}

    @staticmethod
    def service(fqdn, algorithm="RSA", size="2048", curve="", versions="TLS1.2 | TLS1.3", suites="TLS_AES_256_GCM_SHA384"):
        return {"fqdn": fqdn, "zone": "example.com", "port": "443", "key_algorithm": algorithm, "key_size": size, "curve": curve,
                "issuer": "CN=R11,O=Let's Encrypt,C=US", "expiration_date": "2027-03-01T00:00:00Z", "tls_version": versions,
                "cipher_suites": suites, "cnsa_1_0": "NON-COMPLIANT", "cnsa_2_0": "NON-COMPLIANT"}

    def test_keys_outside_the_list_and_old_tls_are_red(self):
        page = self.build(services=[
            self.service("a.example.com"), self.service("b.example.com", size="1024"),
            self.service("example.org", "ECDSA", "384", "P-384", suites="TLS_AES_128_GCM_SHA256")])
        why = self.reasons(page, "CNSA results by domain")
        self.assertEqual(list(why), ["example.com"])  # an allowed key with other suites is explained, not marked
        self.assertIn("1 service uses an RSA-2048 certificate and 1 service uses an RSA-1024 certificate", why["example.com"])
        page = self.build(services=[self.service("example.org", "ECDSA", "384", "P-384", versions="TLS1.1 | TLS1.2")])
        self.assertIn("1 service accepts TLS 1.1 or older", self.reasons(page, "CNSA results by domain")["example.org"])

    def test_findings_on_other_ports_and_origins_reach_their_domain(self):
        page = self.build(CLEAN.replace("## 1. CNSA", "## 1. Certificates that do not cover their hostname (2)\n\n"
                          "Browsers show a warning on these hosts: `mail.example.com:993`, `www.example.org (origin)`.\n\n## 2. CNSA"))
        why = self.reasons(page, "Other DNS and TLS findings by domain")
        self.assertIn("mail.example.com:993", why["example.com"])
        self.assertIn("www.example.org (origin)", why["example.org"])

    def test_open_zone_transfer(self):
        page = self.build(CLEAN.replace("## 1. CNSA", "## 1. Name servers that give away the whole zone (1)\n\n"
                          "| Zone | Name server | Address | Names received |\n| --- | --- | --- | --- |\n"
                          "| `example.com` | ns1.example.net | 8.8.8.8 | 40 |\n\n## 2. CNSA"))
        self.assertIn("ns1.example.net gives a full copy of the zone example.com",
                      self.reasons(page, "Other DNS and TLS findings by domain")["example.com"])
        self.assertIn('id="example-com-axfr"', page)

    def test_a_domain_with_only_third_party_certificates_says_so(self):
        page = self.build(CLEAN.replace("## 1. CNSA", "## 1. Hosts that answer with another organization's certificate (1)\n\n"
                          "| Hostname | Address | Certificate issued to | Valid until |\n| --- | --- | --- | --- |\n"
                          "| `example.com` | 8.8.8.8 | app.other.net | 2027-02-18 |\n\n## 2. CNSA"))
        self.assertEqual(page.count("The only certificates seen in this domain belong to other organizations"), 1)
        self.assertEqual(page.count("No TLS service completed a handshake in this domain"), 1)  # example.org

    def test_alias_with_a_failed_handshake(self):
        page = self.build(hosts=[self.host("old.example.com", "live, TLS handshake fails", "tenant.example.net")])
        self.assertIn("old.example.com", self.reasons(page, "Other DNS and TLS findings by domain")["example.com"])
        self.assertIn('id="example-com-handshake"', page)

    def test_mail_policy_is_inherited_from_the_parent_domain(self):
        mail = ("## 1. Mail records\n\n| Domain | Receives mail | SPF | DMARC policy | CAA |\n| --- | --- | --- | --- | --- |\n"
                "| `example.com` | yes | ends in -all | reject | yes |\n| `sub.example.com` | no | missing | missing | no |\n"
                "| `mx.example.com` | yes | ends in -all | missing | no |\n| `nospf.example.com` | yes | missing | missing | no |\n"
                "| `example.org` | no | missing | missing | no |\n\n## 2. CNSA")
        page = self.build(CLEAN.replace("## 1. CNSA", mail), domains=(
            "example.com", "sub.example.com", "mx.example.com", "nospf.example.com", "example.org"))
        why = self.reasons(page, "Other DNS and TLS findings by domain")
        self.assertEqual(list(why), ["nospf.example.com", "example.org"])
        self.assertEqual(why["nospf.example.com"], "There is no SPF record.")
        self.assertIn("no DMARC policy", why["example.org"])

    def test_a_long_list_of_reasons_opens_in_a_window_that_fits_the_screen(self):
        rows = "".join(f"| `n{n}.example.com` | 2026-12-20 | R11 |\n" for n in range(80))
        page = self.build(CLEAN.replace("## 1. CNSA", "## 1. Certificates expired or about to expire (80)\n\n"
                          "| Hostname | Valid until | Issuer |\n| --- | --- | --- |\n" + rows + "\n## 2. CNSA"))
        why = self.reasons(page, "Other DNS and TLS findings by domain")["example.com"].split("\n")
        self.assertEqual(sum("The certificate of" in line for line in why), 80)
        self.assertRegex(page, r"#why\{[^}]*max-height:\d+vh")
        self.assertRegex(page, r"#why ul\{[^}]*overflow-y:auto")
        self.assertIn("why.showModal()", page)  # the browser places it, closes it with Esc and gives the focus back

    @staticmethod
    def web(fqdn, software=(), port=443, status=200, title="", **more):
        return {"fqdn": fqdn, "port": port, "url": f"https://{fqdn}/", "status": status, "title": title, "layer": "direct",
                "redirects_to": "", "note": "", "software": [{"name": n, "version": v, "category": c, "clue": "x", "order": o}
                                                             for o, (n, v, c) in enumerate(software)]} | more

    def test_the_web_column_is_short_and_opens_the_rest(self):
        shop = (("WordPress", "6.4", "CMS"), ("PHP", "8.1", "Language"), ("nginx", "", "Web server"), ("jQuery", "3.7.1", "Library"))
        edge = {**self.host("edge.example.com"), "hosting": "Cloudflare", "cdn": "Cloudflare"}
        page = self.build(hosts=[self.host("shop.example.com"), edge, self.host("none.example.com")], web=[
            self.web("shop.example.com", shop, title="Shop <b>&"), self.web("edge.example.com", [("Cloudflare", "", "CDN and security")],
                                                                            title="Sign in")])
        cells = {name: cell for name, cell in re.findall(
            r'<td class="mono">([^<]+)</td>.*?<td class="small webcol">(.*?)</td>', page, re.S)}
        shown = {name: html.unescape(re.sub(r"<[^>]+>", "", cell)) for name, cell in cells.items()}
        self.assertEqual(shown["shop.example.com"], "WordPress 6.4, PHP 8.1 +2")
        self.assertEqual(shown["edge.example.com"], "“Sign in” +1")  # the Hosting column already says Cloudflare
        self.assertEqual(shown["none.example.com"], "")
        self.assertNotIn("Cloudflare Cloudflare", page)
        detail = html.unescape(re.search(r'data-why="([^"]*)"', cells["shop.example.com"])[1]).split("\n")
        self.assertEqual(detail, ["https://shop.example.com/ answers 200: Shop <b>&", "CMS: WordPress 6.4", "Language: PHP 8.1",
                                  "Web server: nginx", "Library: jQuery 3.7.1"])
        self.assertIn("one visit to each home page", page)

    def test_a_scan_without_the_fingerprint_has_no_web_column(self):
        page = self.build()
        self.assertNotIn("<th>Web</th>", page)
        self.assertIn("DNS lookups and TLS handshakes only.", page)

    def test_results_without_a_rule_are_told(self):
        page = self.build(CLEAN.replace("## 1. CNSA", "## 1. Something new (3)\n\ntext\n\n## 2. CNSA"),
                          hosts=[self.host("odd.example.com", "a new state")])
        for text in ("Something new", "a new state"):
            self.assertIn(text, page[page.index("<h2>Not classified</h2>"):])
            self.assertIn(text, self.errors)
        self.assertNotIn("<h2>Not classified</h2>", self.build())
        self.assertEqual(self.errors, "")

    def test_every_finding_and_state_of_the_scanner_has_a_rule(self):
        scanner, builder = ((ROOT / p).read_text() for p in ("cnsa_scan/summary.py", "summary_builder.py"))
        titles = re.findall(r'sections\.append\(\(f?"([^"({]+?)(?: \([^"]*)?"', scanner)
        self.assertEqual(len(titles), scanner.count("sections.append("))
        states = re.findall(r'(?:return|else|TAKEN =) "([^"]+)"', re.search(r"def _state\(.*?(?=\ndef )", scanner, re.S)[0]
                            + re.search(r"TAKEN = .*", scanner)[0])
        self.assertEqual(len(states), 10)
        for text in titles + states:
            with self.subTest(text):
                self.assertIn(f'"{text}"', builder)


if __name__ == "__main__":
    unittest.main()
