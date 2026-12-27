"""Name discovery in cnsa_scan, against DNS servers on the loopback interface."""
import tempfile
import unittest
from pathlib import Path

import dns.rcode

from tests.loopback import DNS, Transfers

NAMES = {
    "example.com": {"NS": ["ns.example.com."]},
    "ns.example.com": {"A": ["127.0.0.1"]},
    "www.example.com": {"CNAME": ["lb.example.net."]},
    "lb.example.net": {"A": ["192.0.2.10"]},
    "old.example.com": {"CNAME": ["deleted-lb.example.net."]},
    "chain.example.com": {"CNAME": ["old.example.com."]},
    "loop.example.com": {"CNAME": ["loop.example.com."]},
    "dkim.example.com": {"CNAME": ["key.example.net."]},
    "key.example.net": {"TXT": ['"v=DKIM1"']},
    "empty-cdn.example.com": {"CNAME": ["d111.cloudfront.net."]},
    "d111.cloudfront.net": {"TXT": ['"no address"']},
    "cdn.example.com": {"CNAME": ["d222.cloudfront.net."]},
    "d222.cloudfront.net": {"A": ["192.0.2.50"]},
    "proxied.example.com": {"A": ["104.16.1.1", "172.67.1.1"]},
    "half.example.com": {"A": ["104.16.1.1", "192.0.2.10"]},
    "*.lost.example.org": {"CNAME": ["deleted-lb.example.net."]},
    "lost.example.org": {"NS": ["ns.example.com."]},
    # Two delegated zones, one inside the other, and an alias to a name that is a zone of its own.
    "lab.example.com": {"NS": ["ns.example.com."]},
    "host.lab.example.com": {"A": ["192.0.2.20"]},
    "deep.lab.example.com": {"NS": ["ns.example.com."]},
    "vm.deep.lab.example.com": {"A": ["192.0.2.21"]},
    "shop.example.com": {"CNAME": ["example.net."]},
    "example.net": {"NS": ["ns.example.com."], "A": ["192.0.2.30"]},
    "*.any.lab.example.com": {"A": ["192.0.2.40"]},
    "any.lab.example.com": {"NS": ["ns.example.com."]},
}


class DiscoveryTest(unittest.TestCase):
    def setUp(self):
        self.dns = self.enterContext(DNS(NAMES))

    def resolved(self, name, *domains):
        discovery = self.dns.discovery(*domains or ("example.com",))
        discovery.add(name, "ct:crt.sh")
        discovery.resolve_all()
        discovery.classify()
        return discovery.report()["names"][name]


class TransferTest(DiscoveryTest):
    ZONE = [("example.com", "NS", "ns.example.com."), ("hidden.example.com", "A", "192.0.2.60"),
            ("*.apps.example.com", "A", "192.0.2.61"), ("elsewhere.example.net", "A", "192.0.2.62")]

    def transfer(self, answer, zones=("example.com",), external=False, **options):
        self.found = self.dns.discovery("example.com")
        with Transfers(self.dns.port, answer, **options) as self.server:
            self.found.transfer(zones, external)
        return [(t["zone"], t["result"], t["names"]) for t in self.found.report()["zone_transfers"]]

    def test_an_open_server_is_reported_and_its_names_are_kept(self):
        self.assertEqual(self.transfer(lambda zone: self.ZONE), [("example.com", "open", 3)])
        self.assertEqual(self.found.names["hidden.example.com"]["sources"], {"axfr:ns.example.com"})
        self.assertIn("*.apps.example.com", self.found.names)
        self.assertNotIn("elsewhere.example.net", self.found.names)

    def test_a_copy_cut_halfway_is_still_open(self):
        self.assertEqual(self.transfer(lambda zone: self.ZONE, cut=True), [("example.com", "open", 3)])
        self.assertIn("incomplete", self.found.transfers[0]["detail"])

    def test_a_server_that_says_no_or_hangs_up_refuses(self):
        for answer in (dns.rcode.REFUSED, dns.rcode.NOTAUTH, None):
            with self.subTest(answer=answer):
                self.assertEqual(self.transfer(lambda zone: answer), [("example.com", "refused", 0)])
                self.assertEqual(self.found.names, {})

    def test_a_single_soa_is_not_a_copy(self):
        self.assertNotEqual(self.transfer(lambda zone: [], cut=True)[0][1], "open")

    def test_no_tcp_service_is_no_answer(self):
        found = self.dns.discovery("example.com")
        found.transfer(["example.com"], external=False)
        self.assertEqual(found.transfers[0]["result"], "no answer")

    def test_every_zone_is_asked_once(self):
        zones = ("example.com", "lab.example.com")
        self.transfer(lambda zone: dns.rcode.REFUSED, zones)
        self.assertEqual(sorted(self.server.asked), [(zone, "AXFR") for zone in zones])

    def test_from_outside_an_internal_address_is_left_alone(self):
        self.assertEqual(self.transfer(lambda zone: self.ZONE, external=True), [("example.com", "not checked", 0)])
        self.assertEqual(self.server.asked, [])

    def test_a_zone_without_servers_is_noted(self):
        self.assertEqual(self.transfer(lambda zone: self.ZONE, ("gone.example.com",)), [])
        self.assertIn("zone transfer not checked on gone.example.com: its name servers were not found", self.found.notes)


class ResolutionTest(DiscoveryTest):
    def test_alias_to_a_deleted_target_is_dangling_not_dead(self):
        entry = self.resolved("old.example.com")
        self.assertEqual(entry["classes"], ["dangling_cname", "not_in_export"])
        self.assertEqual(entry["records"], {"CNAME": ["deleted-lb.example.net"]})
        self.assertEqual(entry["rcode"], "NOERROR")

    def test_only_the_first_hop_of_a_broken_chain_is_recorded(self):
        self.assertEqual(self.resolved("chain.example.com")["records"], {"CNAME": ["old.example.com"]})

    def test_alias_to_itself_is_dangling(self):
        entry = self.resolved("loop.example.com")
        self.assertEqual(entry["records"], {"CNAME": ["loop.example.com"]})
        self.assertEqual(entry["classes"], ["dangling_cname", "not_in_export"])

    def test_missing_name_is_dead(self):
        entry = self.resolved("gone.example.com")
        self.assertEqual(entry["classes"], ["dead", "not_in_export"])
        self.assertEqual(entry["records"], {})
        self.assertEqual(entry["rcode"], "NXDOMAIN")

    def test_working_alias_keeps_its_address(self):
        entry = self.resolved("www.example.com")
        self.assertEqual(entry["classes"], ["not_in_export"])
        self.assertEqual(entry["records"], {"A": ["192.0.2.10"], "CNAME": ["lb.example.net"]})

    def test_alias_without_address_is_dangling_only_when_it_points_to_a_cdn(self):
        self.assertEqual(self.resolved("empty-cdn.example.com")["classes"], ["dangling_cname", "not_in_export"])
        self.assertEqual(self.resolved("dkim.example.com")["classes"], ["not_in_export"])

    def test_a_lookup_without_answer_does_not_make_an_alias_dangling(self):
        self.dns.drop["cdn.example.com", "A"] = 99
        entry = self.resolved("cdn.example.com")
        self.assertEqual((entry["rcode"], entry["classes"]), ("TIMEOUT", ["not_in_export"]))

    def test_cloudflare_is_recognised_by_its_addresses(self):
        self.assertEqual(self.resolved("proxied.example.com")["cdn"], "Cloudflare")
        self.assertTrue(self.resolved("proxied.example.com")["proxied"])
        self.assertIsNone(self.resolved("half.example.com")["cdn"])

    def test_one_lost_packet_does_not_lose_the_name(self):
        for rrtype in ("CNAME", "A"):
            self.dns.drop["host.lab.example.com", rrtype] = 1
        self.assertEqual(self.resolved("host.lab.example.com")["records"], {"A": ["192.0.2.20"]})


class ChildZoneTest(DiscoveryTest):
    def test_child_zones_are_found_at_every_level_above_a_known_name(self):
        discovery = self.dns.discovery("example.com")
        discovery.add("vm.deep.lab.example.com", "ct:crt.sh")
        self.assertEqual(sorted(discovery.find_children()), ["deep.lab.example.com", "lab.example.com"])

    def test_only_new_child_zones_are_returned(self):
        discovery = self.dns.discovery("example.com")
        discovery.add("host.lab.example.com", "ct:crt.sh")
        self.assertEqual(discovery.find_children(), ["lab.example.com"])
        discovery.add("deep.lab.example.com", "ct:crt.sh")
        self.assertEqual(discovery.find_children(), ["deep.lab.example.com"])
        self.assertEqual(discovery.find_children(), [])

    def test_child_zone_becomes_a_name_and_the_zone_of_its_names(self):
        discovery = self.dns.discovery("example.com")
        discovery.add("host.lab.example.com", "ct:crt.sh")
        discovery.find_children()
        discovery.resolve_all()
        discovery.classify()
        names = discovery.report()["names"]
        self.assertEqual(names["lab.example.com"]["classes"], ["delegation", "not_in_export"])
        self.assertEqual(names["lab.example.com"]["sources"], ["delegation"])
        self.assertEqual(names["host.lab.example.com"]["zone"], "lab.example.com")

    def test_alias_to_a_name_that_is_a_zone_is_not_a_child_zone(self):
        discovery = self.dns.discovery("example.com")
        discovery.add("shop.example.com", "ct:crt.sh")
        self.assertEqual(discovery.find_children(), [])
        discovery.resolve_all()
        discovery.classify()
        self.assertEqual(discovery.report()["names"]["shop.example.com"]["classes"], ["not_in_export"])

    def test_one_lost_packet_does_not_hide_a_child_zone(self):
        self.dns.drop["lab.example.com", "NS"] = 1
        discovery = self.dns.discovery("example.com")
        discovery.add("host.lab.example.com", "ct:crt.sh")
        self.assertEqual(discovery.find_children(), ["lab.example.com"])

    def test_wildcards_are_judged_in_the_closest_zone(self):
        discovery = self.dns.discovery("example.com")
        discovery.add("made-up.any.lab.example.com", "ct:crt.sh")
        discovery.add("host.lab.example.com", "ct:crt.sh")
        discovery.detect_wildcards(discovery.find_children())
        discovery.resolve_all()
        discovery.classify()
        self.assertEqual(list(discovery.wildcards), ["any.lab.example.com"])
        names = discovery.report()["names"]
        self.assertEqual(names["made-up.any.lab.example.com"]["classes"], ["not_in_export", "wildcard_answer"])
        self.assertEqual(names["host.lab.example.com"]["classes"], ["not_in_export"])

    def test_names_that_only_exist_through_a_broken_wildcard_say_so(self):
        discovery = self.dns.discovery("lost.example.org")
        discovery.add("made-up.lost.example.org", "ct:crt.sh")
        discovery.detect_wildcards(discovery.domains)
        discovery.resolve_all()
        discovery.classify()
        self.assertEqual(discovery.report()["names"]["made-up.lost.example.org"]["classes"],
                         ["dangling_cname", "not_in_export", "wildcard_answer"])


class WordListTest(DiscoveryTest):
    def wordlist(self, discovery, zones, *words):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "words.txt"
            path.write_text("# comment\n" + "\n".join(words), encoding="utf-8")
            discovery.wordlist(path, zones)
        return sorted(discovery.names)

    def test_every_zone_given_is_searched(self):
        discovery = self.dns.discovery("example.com")
        self.assertEqual(self.wordlist(discovery, ["example.com", "lab.example.com"], "www", "host", "gone"),
                         ["host.lab.example.com", "www.example.com"])

    def test_aliases_to_deleted_targets_count_as_found(self):
        discovery = self.dns.discovery("example.com")
        self.assertEqual(self.wordlist(discovery, ["example.com"], "old", "gone"), ["old.example.com"])

    def test_a_name_without_address_counts_as_found(self):
        """The name of a child zone often has nothing but its NS records."""
        discovery = self.dns.discovery("example.com")
        self.assertEqual(self.wordlist(discovery, ["example.com"], "lab"), ["lab.example.com"])
        self.assertEqual(discovery.find_children(), ["lab.example.com"])

    def test_wildcard_zones_are_skipped_and_noted(self):
        discovery = self.dns.discovery("lost.example.org")
        discovery.detect_wildcards(discovery.domains)
        self.assertEqual(self.wordlist(discovery, ["lost.example.org"], "www", "old"), [])
        self.assertEqual(discovery.notes, ["wildcard zones skipped for brute force: lost.example.org"])

    def signed(self, **more):
        """As with DNSSEC on Cloudflare: for the resolver any name of two zones exists, and their own servers know better."""
        self.enterContext(DNS({**NAMES, **more}, "127.0.0.2", self.dns.port))
        self.dns.table = {**NAMES, **more, "ns.example.com": {"A": ["127.0.0.2"]}, "*.example.com": {}, "*.example.net": {}}

    def test_a_resolver_that_says_yes_to_any_name_does_not_stop_the_word_list(self):
        self.signed()
        discovery = self.dns.discovery("example.com")
        discovery.detect_wildcards(discovery.domains)
        self.assertEqual(self.wordlist(discovery, ["example.com"], "www", "lab", "gone"),
                         ["lab.example.com", "www.example.com"])
        self.assertEqual((discovery.wildcards, discovery.notes), ({}, []))

    def test_the_servers_of_the_zone_tell_if_a_name_without_records_exists(self):
        self.signed()
        gone, silent = self.resolved("gone.example.com"), self.resolved("key.example.net", "example.net")
        self.assertEqual((gone["rcode"], gone["classes"]), ("NXDOMAIN", ["dead", "not_in_export"]))
        self.assertEqual((silent["rcode"], silent["classes"]), ("NOERROR", ["not_in_export"]))  # it has a TXT record

    def test_an_alias_to_a_name_that_only_exists_for_the_resolver_is_broken(self):
        self.signed(**{"promo.example.com": {"CNAME": ["gone.example.net."]}})
        self.assertIn("dangling_cname", self.resolved("promo.example.com")["classes"])
        self.assertNotIn("dangling_cname", self.resolved("dkim.example.com")["classes"])

    def test_a_zone_is_skipped_when_nobody_can_tell_which_names_exist(self):
        for case, more in (("a wildcard with only a TXT record", {"*.example.com": {"TXT": ['"v=spf1 -all"']}}),
                           ("servers that do not answer", {"*.example.com": {}, "ns.example.com": {"A": ["127.0.0.3"]}})):
            with self.subTest(case):
                self.dns.table = {**NAMES, **more}
                discovery = self.dns.discovery("example.com", timeout=0.6)
                discovery.detect_wildcards(discovery.domains)
                self.assertEqual(self.wordlist(discovery, ["example.com"], "www", "gone"), [])
                self.assertEqual(discovery.notes, ["wildcard zones skipped for brute force: example.com"])

    def test_questions_go_to_the_servers_of_the_zone_not_to_the_resolver(self):
        with DNS(NAMES, "127.0.0.2", self.dns.port) as own:
            self.dns.table = {**NAMES, "ns.example.com": {"A": ["127.0.0.2"]}}
            discovery = self.dns.discovery("example.com")
            self.assertEqual(self.wordlist(discovery, ["example.com"], "www", "gone"), ["www.example.com"])
            self.assertIn(("gone.example.com", "A"), own.asked)
        self.assertNotIn(("gone.example.com", "A"), self.dns.asked)

    def test_the_questions_of_the_word_list_share_a_few_sockets(self):
        with DNS(NAMES, "127.0.0.2", self.dns.port) as own:
            self.dns.table = {**NAMES, "ns.example.com": {"A": ["127.0.0.2"]}}
            discovery = self.dns.discovery("example.com")
            self.wordlist(discovery, ["example.com"], *(f"word{n}" for n in range(60)))
        self.assertGreater(len(own.asked), 60)
        self.assertLessEqual(len(own.clients), discovery.workers)

    def test_the_resolver_is_used_when_the_servers_of_the_zone_do_not_answer(self):
        self.dns.table = {**NAMES, "ns.example.com": {"A": ["127.0.0.3"]}}
        discovery = self.dns.discovery("example.com")
        self.assertEqual(self.wordlist(discovery, ["example.com"], "www", "gone"), ["www.example.com"])

    def test_questions_without_answer_are_noted(self):
        self.dns.drop["www.example.com", "A"] = 99
        discovery = self.dns.discovery("example.com", timeout=0.3)
        self.assertEqual(self.wordlist(discovery, ["example.com"], "www", "old"), ["old.example.com"])
        self.assertEqual(discovery.notes, ["1 of 2 word list queries on example.com got no answer; "
                                           "names may be missing"])


if __name__ == "__main__":
    unittest.main()
