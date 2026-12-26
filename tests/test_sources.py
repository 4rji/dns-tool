"""Where cnsa_scan gets its names: certificate logs and the previous scan."""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cnsa_scan.discover import Discovery
from tests.loopback import Web


def discovery(*domains):
    return Discovery(domains, ["127.0.0.1"], log=lambda *_: None)


class CrtShTest(unittest.TestCase):
    def ask(self, answer, *zones):
        """Run the crt.sh step against ``answer(query)``, on a clock where pauses take no real time."""
        self.web = self.enterContext(Web(answer))
        self.clock = 0

        def sleep(seconds):
            self.clock += seconds

        found = discovery("example.com")
        with mock.patch("cnsa_scan.discover.CRTSH", self.web.url), \
                mock.patch("cnsa_scan.discover.time", SimpleNamespace(sleep=sleep, monotonic=lambda: self.clock)):
            found.crtsh(zones)
        return found

    def test_every_zone_is_asked(self):
        found = self.ask(lambda q: [{"name_value": "host" + q["q"][1:] + "\n*" + q["q"][1:]}],
                         "example.com", "lab.example.com")
        self.assertEqual(sorted(found.names), ["*.example.com", "*.lab.example.com",
                                               "host.example.com", "host.lab.example.com"])
        self.assertEqual(found.names["host.lab.example.com"]["sources"], {"ct:crt.sh"})

    def test_a_cut_answer_is_completed_with_the_current_certificates(self):
        def answer(query):
            if query["q"] == "%.lab.example.com":
                return [{"name_value": "host.lab.example.com"}]
            return [{"name_value": "new.example.com"}] if "exclude" in query else [
                {"name_value": "old.example.com"}] * 4950

        found = self.ask(answer, "example.com", "lab.example.com")
        self.assertEqual(sorted(found.names), ["host.lab.example.com", "new.example.com", "old.example.com"])
        self.assertEqual([q["q"] for q in self.web.asked if q.get("exclude") == "expired"], ["%.example.com"])

    def test_a_failed_question_is_asked_again(self):
        answers = iter([502, 502, 502, [{"name_value": "host.example.com"}]])
        found = self.ask(lambda q: next(answers), "example.com")
        self.assertEqual(list(found.names), ["host.example.com"])
        self.assertEqual(found.notes, [])

    def test_an_answer_that_is_not_a_list_counts_as_a_failure(self):
        answers = iter([{"error": "busy"}, [{"name_value": "host.example.com"}]])
        self.assertEqual(list(self.ask(lambda q: next(answers), "example.com").names), ["host.example.com"])

    def test_crtsh_down_is_noted_and_does_not_hold_the_scan(self):
        zones = [f"z{i}.example.com" for i in range(40)]
        found = self.ask(lambda q: 502, *zones)
        self.assertEqual(found.notes, ["crt.sh unavailable for " + ", ".join(zones) + "; CT coverage incomplete"])
        self.assertLess(self.clock, 20 * 60)
        self.assertLess(len(self.web.asked), 100)


class CertspotterTest(unittest.TestCase):
    def ask(self, found, answer):
        web = self.enterContext(Web(answer))
        with mock.patch("cnsa_scan.discover.CERTSPOTTER", web.url):
            found.certspotter()
        return web.asked

    @staticmethod
    def page(first, size):
        return [{"id": str(i), "dns_names": [f"h{i}.example.com"]} for i in range(first, first + size)]

    def test_pages_are_read_to_the_end_and_the_position_is_kept(self):
        found = discovery("example.com")
        asked = self.ask(found, lambda q: self.page(100, 2) if q.get("after") == "99" else self.page(0, 100))
        self.assertEqual(len(found.names), 102)
        self.assertEqual(found.names["h101.example.com"]["sources"], {"ct:certspotter"})
        self.assertEqual([q.get("after") for q in asked], [None, "99"])
        self.assertEqual(found.report()["certspotter"], {"example.com": "101"})

    def test_reading_resumes_where_the_previous_scan_stopped(self):
        found = discovery("example.com")
        found.certspotter_read = {"example.com": "101"}
        asked = self.ask(found, lambda q: [])
        self.assertEqual([q["after"] for q in asked], ["101"])
        self.assertEqual(found.report()["certspotter"], {"example.com": "101"})

    def test_every_domain_gets_its_first_page_before_the_long_ones_go_on(self):
        found = discovery("example.com", "example.org")
        asked = self.ask(found, lambda q: 429 if "after" in q else
                         self.page(0, 100) if q["domain"] == "example.com" else [])
        self.assertEqual([q["domain"] for q in asked], ["example.com", "example.org", "example.com"])

    def test_the_hourly_limit_is_noted_and_the_position_survives(self):
        found = discovery("example.com", "example.org")
        found.certspotter_read = {"example.com": "101"}
        self.ask(found, lambda q: 429)
        self.assertEqual(found.notes, ["Certspotter stopped answering (HTTP Error 429: Too Many Requests); current "
                                       "certificates not read to the end for: example.com, example.org"])
        self.assertEqual(found.report()["certspotter"], {"example.com": "101"})


class PreviousScanTest(unittest.TestCase):
    def test_names_states_and_position_are_carried_over(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts = Path(folder) / "hosts.csv"
            hosts.write_text('hostname,state\nwww.example.com,"live, TLS"\n*.example.com,certificate wildcard\n'
                             "'-a.example.com,no longer exists\n"
                             "www.example.net,broken alias\n", encoding="utf-8")
            (Path(folder) / "discovery.json").write_text(json.dumps({"certspotter": {"example.com": "7"}}),
                                                         encoding="utf-8")
            found = discovery("example.com")
            states = found.previous(hosts)
        self.assertEqual(states["www.example.com"], "live, TLS")
        self.assertEqual(sorted(found.names), ["*.example.com", "-a.example.com", "www.example.com"])
        self.assertEqual(found.names["www.example.com"]["sources"], {"previous-scan"})
        self.assertEqual(found.certspotter_read, {"example.com": "7"})


if __name__ == "__main__":
    unittest.main()
