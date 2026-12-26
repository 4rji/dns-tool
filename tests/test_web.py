"""cnsa_scan/web.py: what each home page gives away, asking for as little as a browser would."""
import csv
import gzip
import json
import tempfile
import time
import unittest
from pathlib import Path

from cnsa_scan import web
from cnsa_scan.__main__ import Target
from tests.loopback import Site, certificate

HTML = [("Content-Type", "text/html; charset=utf-8")]
ICON, LONG = -293151631, -757223386


def answer(headers=(), body="", status=200):
    return web.Page("https://www.example.com/", status, [tuple(h.split(": ", 1)) for h in headers], body.encode())


class SignaturesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.signatures = web.Signatures()

    def names(self, *pages):
        return [web.label(s) for s in self.signatures.software(pages)]

    def test_products_and_versions(self):
        wordpress = ('<meta name="generator" content="WordPress 6.4.2" /><link href="/wp-content/plugins/contact-form-7/includes/css/'
                     'styles.css?ver=5.8.4"><script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>')
        for headers, body, expected in (
                (["Server: nginx/1.24.0", "X-Powered-By: PHP/8.1.2-1ubuntu2.14"], wordpress,
                 ["WordPress 6.4.2", "PHP 8.1.2", "nginx 1.24.0", "Contact Form 7 5.8.4", "Ubuntu", "jQuery 3.7.1"]),
                (["Server: Apache/2.4.57 (Debian) OpenSSL/1.1.1w mod_perl/2.0.12 Perl/v5.36.0"], "",
                 ["Perl 5.36.0", "Apache 2.4.57", "Debian", "OpenSSL 1.1.1w"]),
                (["Server: Microsoft-IIS/8.5", "X-AspNet-Version: 4.0.30319", "X-Powered-By: ASP.NET"], "",
                 ["ASP.NET 4.0.30319", "Microsoft IIS 8.5", "Windows Server", "Windows Server 2012 R2"]),
                (["Server: Apache-Coyote/1.1"], "<h3>Apache Tomcat/8.5.32</h3>", ["Java", "Apache Tomcat 8.5.32"]),
                (["Server: Jetty(10.0.18)", "X-Jenkins: 2.426.1"], "", ["Jenkins 2.426.1", "Java", "Jetty 10.0.18"]),
                (["Server: cloudflare", "CF-RAY: 8a-MAD"], '"buildInfo":{"hideVersion":false,"version":"10.2.2","commit":"x"}',
                 ["Grafana 10.2.2", "Cloudflare"]),
                (["Server: nginx-ingress"], "", ["Kubernetes ingress"]),
                (["Server: nginx/1.25.3-1ubuntu"], "", ["nginx 1.25.3", "Ubuntu"]),
                (["Server: Apache/2.4.57-dev"], "", ["Apache 2.4.57"]), (["Server: Apache-Something/3.1"], "", []),
                (["Location: https://login.microsoftonline.com/common/oauth2"], "", ["Microsoft Entra ID sign-in"]),
                ([], '<a href="https://blog.example.net/wp-content/uploads/a.png">Apache Tomcat and nginx</a>', [])):
            with self.subTest(expected):
                self.assertEqual(self.names(answer(headers, body)), expected)

    def test_the_answers_of_the_way_count_too(self):
        self.assertEqual(self.names(answer(["Set-Cookie: PHPSESSID=secret; path=/", "Server: nginx"], status=302),
                                    answer(["Server: nginx/1.18.0"], "<p>hello</p>")), ["PHP", "nginx 1.18.0"])

    def test_every_product_has_a_category_and_a_clue(self):
        self.assertEqual({name for name, *_ in self.signatures.rules}, set(self.signatures.category))
        self.assertGreater(len(self.signatures.category), 300)
        self.assertLessEqual(set(web.MINOR), set(self.signatures.category.values()))

    def test_a_mistake_in_the_file_names_the_product(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "web.yaml"
            for text, expected in (
                    ("CMS:\n  Mine: {html: '('}", "Mine: "), ("CMS:\n  Mine: {headrs: {server: x}}", "Mine: .*headrs"),
                    ("CMS:\n  Mine: {html: 'a*'}", "Mine: .*matches any page"), ("CMS:\n  Mine: 3", "Mine: "),
                    ("CMS:\n  Mine: {html: a, implies: Other}", "not in the file: Other"), ("CMS: [", "web.yaml"),
                    ("CMS:\n  Mine: {html: a}\nLibrary:\n  Mine: {html: b}", "Mine: it is in the file twice"), ("", "web.yaml")):
                with self.subTest(text):
                    path.write_text(text)
                    with self.assertRaisesRegex(ValueError, expected):
                        web.Signatures(path)

    def test_a_page_made_to_stop_the_scan(self):
        for text in ("<meta " * 90_000, "<title" * 90_000, '<link a="' * 60_000, "<script>" + "a" * web.SIZE,
                     "/plugins/elementor/" * 28_000, 'content="JIRA"' * 37_000, "Powered by Gitea Version: " * 20_000):
            with self.subTest(text[:20]):
                started = time.monotonic()
                self.names(answer(body=text))
                self.assertLess(time.monotonic() - started, 5)


class PageTest(unittest.TestCase):
    def test_text_of_a_page(self):
        page = answer(body="<title>\n Shop &amp; more \u202e\x1b[31m</title>")
        self.assertEqual(page.title, "Shop & more [31m")
        latin = web.Page("http://a.example/", 200, [("Content-Type", "text/html; charset=iso-8859-1")], b"<title>Espa\xf1a</title>")
        self.assertEqual(latin.title, "España")
        self.assertEqual(web.Page("http://a.example/", 200, [("Content-Type", "text/html; charset=hex")], b"<title>a</title>").title, "a")
        self.assertEqual(answer(body="<title>301 Moved</title>", status=301).title, "")

    def test_where_a_page_sends_the_visitor(self):
        for headers, body, status, expected in (
                (["Location: /login?a=1#top"], "", 302, "https://www.example.com/login?a=1"),
                (["Location: //other.example/"], "", 301, "https://other.example/"),
                (["Location: /ignored"], "", 200, ""),
                (["Refresh: 0; url=/start"], "", 200, "https://www.example.com/start"),
                ([], "<META http-equiv='refresh' content='1;url=/login?from=%2F'>", 403, "https://www.example.com/login?from=%2F"),
                ([], '<meta http-equiv="refresh" content="300;url=/">', 200, ""),
                ([], '<noscript><meta http-equiv="refresh" content="0;url=/no-js"></noscript>', 200, "")):
            with self.subTest(headers=headers, body=body):
                self.assertEqual(answer(headers, body, status).next, expected)

    def test_icon_hash(self):  # values of the mmh3 package, as in Shodan
        for data, expected in ((b"", 0), (b"\x00\x00\x01\x00 icon", ICON), (bytes(range(256)), LONG)):
            self.assertEqual(web.icon_hash(data), expected)


class VisitorTest(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.foreign = []

    def visit(self, site, scheme="http", timeout=2, own_record=True, name="www.example.com"):
        visitor = web.Visitor(web.Signatures(), lambda cert: "app.other.net" in cert["dns_names"], "openssl", timeout)
        return visitor.visit(web.Host(name, site.address, "direct", own_record, [(site.port, scheme)]))

    def site(self, pages, **options):
        return self.enterContext(Site(pages, **options))

    def test_redirects_inside_the_service_and_its_icon(self):
        icon = b"\x00\x00\x01\x00 icon"
        site = self.site({
            "/": (302, [("Location", "/app/"), ("Set-Cookie", "laravel_session=secret; HttpOnly")], b""),
            "/app/": (200, HTML, b'<title>Panel</title><link rel="shortcut icon" href="img/i.ico">'
                                 b'<meta name="generator" content="Hugo 0.111.3">'),
            "/app/img/i.ico": (200, [], icon)})
        row, = self.visit(site)
        host = f"www.example.com:{site.port}"
        self.assertEqual(site.asked, [(host, "/"), (host, "/app/"), (host, "/app/img/i.ico")])
        self.assertEqual((row["status"], row["title"], row["icon"], row["cookies"]), (200, "Panel", ICON, ["laravel_session"]))
        self.assertEqual([web.label(s) for s in row["software"]], ["Hugo 0.111.3", "Laravel", "PHP"])
        self.assertNotIn("secret", json.dumps(row))

    def test_other_places_are_told_and_not_visited(self):
        other = self.site({})
        site = self.site({"/": (301, [("Location", f"http://www.example.com:{other.port}/x")], b"")})
        row, = self.visit(site)
        self.assertEqual((row["redirects_to"], row["status"]), (f"http://www.example.com:{other.port}/x", 301))
        self.assertEqual((len(site.asked), other.asked), (1, []))  # not even the icon

    def test_redirects_without_end(self):
        site = self.site({"/": (302, [("Location", "/a")], b""), "/a": (302, [("Location", "/")], b"")})
        self.assertEqual(self.visit(site)[0]["status"], 302)
        site = self.site(lambda h: (h.send_response(302), h.send_header("Location", h.path + "x"), h.end_headers()))
        self.visit(site)
        self.assertEqual(len([path for _, path in site.asked if "ico" not in path]), web.HOPS + 1)

    def test_the_address_of_another_organization_gets_no_request(self):
        pem = certificate(self.folder, ["app.other.net"])
        site = self.site({"/": (200, HTML, b"theirs")}, pem=pem)
        plain = self.site({"/": (200, HTML, b"theirs")})
        visitor = web.Visitor(web.Signatures(), lambda cert: "app.other.net" in cert["dns_names"], "openssl", 2)
        rows = visitor.visit(web.Host("www.example.com", "127.0.0.1", "direct", True, [(site.port, "https"), (plain.port, "http")]))
        self.assertEqual([r["other_owner"] for r in rows], [["app.other.net"]])
        self.assertEqual((site.asked, plain.asked), ([], []))
        # Behind an alias, the certificate of the provider is normal.
        self.assertEqual(self.visit(site, "https", own_record=False)[0]["status"], 200)

    def test_tls_with_the_name_of_the_host(self):
        site = self.site({"/": (200, HTML, b"<title>Mine</title>")}, pem=certificate(self.folder, ["www.example.com"]))
        row, = self.visit(site, "https")
        self.assertEqual((row["title"], row["url"]), ("Mine", f"https://www.example.com:{site.port}/"))
        self.assertEqual(self.visit(self.site({}), "https")[0]["note"][:11], "TLS failed:")

    def test_odd_servers(self):
        def slow(handler):
            handler.send_response(200)
            handler.end_headers()
            try:
                for _ in range(200):
                    handler.wfile.write(b"<p>.")
                    time.sleep(0.05)
            except OSError:
                pass

        def endless(handler):
            handler.send_response(200)
            handler.end_headers()
            try:
                handler.wfile.write(b"<title>Endless</title>")
                while True:
                    handler.wfile.write(b"x" * 65536)
            except OSError:
                pass

        cut = "\r\n".join(["HTTP/1.1 200 OK", "Content-Length: 9999", "", "<title>Cut</title>"]).encode()
        started = time.monotonic()
        self.assertEqual(self.visit(self.site(slow), timeout=0.4)[0]["status"], 200)  # 10 s of page, 2 s of patience
        self.assertLess(time.monotonic() - started, 5)
        started = time.monotonic()
        self.assertEqual(self.visit(self.site(endless))[0]["title"], "Endless")
        self.assertLess(time.monotonic() - started, 5)  # it stops by size, long before its 10 s
        self.assertEqual(self.visit(self.site(lambda h: h.wfile.write(cut)))[0]["title"], "Cut")
        self.assertEqual(self.visit(self.site(lambda h: h.wfile.write(b"SSH-2.0-x\r\n")))[0]["note"][:16], "not a web answer")
        self.assertEqual(self.visit(self.site(lambda h: None))[0]["note"], "it closed the connection")
        self.assertEqual(self.visit(self.site(lambda h: time.sleep(2)), timeout=0.2)[0]["note"], "no answer in time")
        packed = gzip.compress(b"<title>Packed</title>")
        self.assertEqual(self.visit(self.site({"/": (200, [("Content-Encoding", "gzip")], packed)}))[0]["title"], "Packed")

    def test_malformed_addresses_do_not_lose_the_page(self):
        site = self.site({"/": (200, HTML, b'<title>Mine</title><link rel="icon" href="http://[">')})
        self.assertEqual(self.visit(site)[0]["title"], "Mine")
        for place in ("http://[", "http://www.example.com:port/", "http://www.example.com:99999/"):
            with self.subTest(place):
                row, = self.visit(self.site({"/": (302, [("Location", place), ("Server", "nginx")], b"")}))
                self.assertEqual((row["status"], [s["name"] for s in row["software"]]), (302, ["nginx"]))
                self.assertLessEqual(web.redirect_hosts([row]), {"www.example.com"})

    def test_a_closed_port_and_a_browser_check(self):
        with Site({}) as closed:
            pass
        self.assertEqual(self.visit(closed), [])
        site = self.site({"/": (403, [("cf-mitigated", "challenge"), ("Server", "cloudflare")], b"<title>Just a moment...</title>")})
        row, = self.visit(site)
        self.assertIn("browser check", row["note"])
        self.assertEqual(len(site.asked), 1)

    def test_nothing_that_is_not_an_image_is_an_icon(self):
        page = (200, HTML, b"<title>Every path is this page</title>")
        self.assertIsNone(self.visit(self.site({"/": page, "/favicon.ico": page}))[0]["icon"])


class HostsTest(unittest.TestCase):
    def test_which_ports_are_visited(self):
        def target(name, port, layer="direct", full=True, ip="8.8.8.8"):
            return Target(name, ip, port, layer, "", True, full)

        targets = [target("a.example.com", p) for p in (443, 8443, 993, 25)] + [
            target("a.example.com", 443, full=False, ip="8.8.4.4"), target("cdn.example.com", 443, "edge"),
            target("cdn.example.com", 8443, "edge"), target("back.example.com", 4443, "origin"), target("taken.example.com", 443)]
        self.assertEqual({(h.fqdn, h.layer): h.ports for h in web.hosts(targets, [80, 8080])}, {
            ("a.example.com", "direct"): [(443, "https"), (8443, "https"), (80, "http"), (8080, "http")],
            ("cdn.example.com", "edge"): [(443, "https"), (80, "http")],
            ("back.example.com", "origin"): [(4443, "https")],
            ("taken.example.com", "direct"): [(443, "https"), (80, "http"), (8080, "http")]})

        def result(name, port, **more):
            return {"fqdn": name, "ip": "8.8.8.8", "port": port, "certs": [1], "tls": [], **more}

        after = [result("a.example.com", 8443), result("taken.example.com", 443, certs=[], third_party={}),
                 result("cdn.example.com", 443, certs=[])]
        self.assertEqual({h.fqdn: h.ports for h in web.hosts(targets, [80, 8080], after)}, {
            "a.example.com": [(8443, "https"), (80, "http"), (8080, "http")], "cdn.example.com": [(80, "http")]})


class ResultsTest(unittest.TestCase):
    @staticmethod
    def service(port=443, title="", software=(), status=200, **more):
        return dict.fromkeys(web.COLUMNS, "") | {
            "fqdn": "www.example.com", "ip": "8.8.8.8", "port": port, "layer": "direct", "status": status, "title": title,
            "url": f"http{'s' if port == 443 else ''}://www.example.com/", "cookies": ["a", "b"], "icon": None,
            "answers": [{"url": "https://www.example.com/", "status": 200, "headers": {"server": ["nginx"]}}],
            "software": [{"name": n, "version": v, "category": c, "clue": "x", "order": o} for o, n, v, c in software]} | more

    def test_files(self):
        services = [
            self.service(80, status=301, redirects_to="javascript:alert(1)", software=[(5, "nginx", "1.24.0", "Web server")]),
            self.service(443, "=1+1 <script>alert(1)</script>", [(1, "WordPress", "6.4", "CMS"), (5, "nginx", "", "Web server")]),
            self.service(8443, status=None, note="no answer in time", fqdn="b.example.com")]
        others = [{"fqdn": "old.example.com", "ip": "8.8.4.4", "port": 443, "layer": "direct", "other_owner": ["app.other.net"]}]
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder) / "new"
            web.write(folder, services, others, {"as_of": "2026-12-26T19:54:00Z", "vantage": "external",
                                                 "domains": ["example.com"], "http_ports": "80"})
            data, page = json.loads((folder / "web.json").read_text()), (folder / "web.html").read_text()
            with (folder / "web.csv").open(newline="") as stream:
                rows = list(csv.DictReader(stream))
        self.assertEqual((len(data["services"]), data["other_organizations"]), (3, others))
        self.assertEqual([(r["fqdn"], r["port"], r["software"]) for r in rows], [
            ("b.example.com", "8443", ""), ("www.example.com", "443", "WordPress 6.4 | nginx"), ("www.example.com", "80", "nginx 1.24.0")])
        self.assertEqual((rows[1]["title"], rows[1]["cookies"]), ("'=1+1 <script>alert(1)</script>", "a | b"))  # not a formula
        self.assertNotIn("<script>alert", page)
        self.assertNotIn('href="javascript', page)
        self.assertIn("nginx 1.24.0", page)
        self.assertIn("app.other.net", page)

    def test_one_line_per_host(self):
        found = web.by_host([
            self.service(80, software=[(5, "nginx", "1.24.0", "Web server")]),
            self.service(443, software=[(5, "nginx", "", "Web server"), (1, "WordPress", "6.4", "CMS")]),
            self.service(8443, status=None), self.service(layer="origin")])
        self.assertEqual([r["port"] for r in found["www.example.com"]], [443, 80])
        self.assertEqual([web.label(s) for s in web.merged(found["www.example.com"])], ["WordPress 6.4", "nginx 1.24.0"])

    def test_scan_separates_the_addresses_of_others(self):
        class Fake:
            def visit(self, host):
                old = {"other_owner": ["app.other.net"], "fqdn": host, "ip": "8.8.8.8", "port": 443}
                return [old if host == "old" else ResultsTest.service()]

        log = []
        services, others = web.scan(["old", "www"], Fake(), 2, log.append)
        self.assertEqual((len(services), [o["fqdn"] for o in others]), (1, ["old"]))
        self.assertIn("answers for app.other.net", log[0])


if __name__ == "__main__":
    unittest.main()
