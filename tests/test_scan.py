"""What cnsa_scan probes, and how it treats an address that answers for another organization."""
import tempfile
import unittest
from pathlib import Path

from cnsa_scan.__main__ import Target, arguments, scan_one, targets_from
from cnsa_scan.tables import openssl_binary, suite_table
from tests.loopback import DNS, TLS, certificate

NAMES = {
    "example.com": {"NS": ["ns.example.com."]},
    "ns.example.com": {"A": ["8.8.4.4"]},
    "own.example.com": {"A": ["8.8.8.8"]},
    "near.example.com": {"CNAME": ["own.example.com."]},
    "service.example.com": {"CNAME": ["tenant.saas.example."]},
    "tenant.saas.example": {"A": ["9.9.9.9"]},
    "far.example.com": {"CNAME": ["service.example.com."]},
    "office.example.com": {"A": ["10.0.0.5"]},
    "many.example.com": {"A": ["8.8.8.8", "9.9.9.9"]},
    "proxied.example.com": {"A": ["104.16.1.1", "172.67.1.1"]},
    "gone.example.com": {"CNAME": ["deleted.example.net."]},
}


class OwnerTest(unittest.TestCase):
    """The decision between "the certificate is yours" and "another organization answers here"."""

    def other(self, *names, issuer="CN=Public CA", subject="CN=leaf"):
        found = DNS({})
        self.addCleanup(found.server.server_close)
        return found.discovery("example.com", "example.org").other_owner(
            {"dns_names": list(names), "issuer": issuer, "subject": subject})

    def test_names_of_another_organization(self):
        self.assertTrue(self.other("app.other.net", "*.other.net"))

    def test_lookalike_names_are_not_yours(self):
        self.assertTrue(self.other("myexample.com", "example.com.other.net"))

    def test_one_name_in_any_of_your_domains_is_enough(self):
        self.assertFalse(self.other("app.other.net", "*.lab.example.org"))

    def test_self_signed_certificates_say_nothing(self):
        self.assertFalse(self.other("appliance.vendor.net", issuer="CN=appliance", subject="CN=appliance"))

    def test_certificates_without_public_names_say_nothing(self):
        self.assertFalse(self.other())
        self.assertFalse(self.other("localhost", "ingress.local", "kubernetes.default.svc"))


class TargetsTest(unittest.TestCase):
    def targets(self, name, *options):
        server = self.enterContext(DNS(NAMES))
        found = server.discovery("example.com")
        found.add(name, "ct:crt.sh")
        found.resolve_all()
        found.classify()
        return targets_from(found, arguments(["--ports", "443", *options]), {name})

    def test_address_in_your_own_zone(self):
        self.assertEqual(self.targets("own.example.com"),
                         [Target("own.example.com", "8.8.8.8", 443, "direct", "", own_record=True, full=True)])

    def test_alias_is_yours_only_when_it_ends_in_your_zones(self):
        self.assertTrue(self.targets("near.example.com")[0].own_record)
        self.assertFalse(self.targets("service.example.com")[0].own_record)
        self.assertFalse(self.targets("far.example.com")[0].own_record)

    def test_internal_addresses_are_not_probed_from_outside(self):
        self.assertEqual(self.targets("office.example.com"), [])

    def test_internal_addresses_are_probed_from_inside_and_never_judged(self):
        target, = self.targets("office.example.com", "--vantage", "internal")
        self.assertEqual((target.ip, target.own_record, target.full), ("10.0.0.5", False, True))

    def test_only_the_first_address_is_enumerated(self):
        self.assertEqual([(t.ip, t.full) for t in self.targets("many.example.com")],
                         [("8.8.8.8", True), ("9.9.9.9", False)])

    def test_the_other_addresses_of_a_cdn_are_skipped(self):
        self.assertEqual([(t.ip, t.layer, t.provider) for t in self.targets("proxied.example.com")],
                         [("104.16.1.1", "edge", "Cloudflare")])

    def test_names_without_address_are_skipped(self):
        self.assertEqual(self.targets("gone.example.com"), [])


class ScanOneTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.own = certificate(folder, ["own.example.com"])
        cls.other = certificate(folder, ["app.other.net", "*.other.net"])
        cls.binary, cls.pq = openssl_binary()
        cls.table = suite_table(cls.binary)

    def scan(self, pem, **options):
        self.server = self.enterContext(TLS("127.0.0.1", pem=pem))
        names = self.enterContext(DNS(NAMES)).discovery("example.com")
        target = Target("own.example.com", "127.0.0.1", self.server.port, "direct", "", **options)
        return scan_one(target, names, self.table, self.binary, self.pq, 3.0, "2026-12-17T00:00:00Z")

    def test_another_organization_is_reported_after_one_handshake(self):
        result = self.scan(self.other, own_record=True)
        seen = result["third_party"]
        self.assertEqual((seen["fqdn"], seen["ip"], seen["port"], seen["seen"]),
                         ("own.example.com", "127.0.0.1", self.server.port, "2026-12-17T00:00:00Z"))
        self.assertEqual(seen["dns_names"], ["app.other.net", "*.other.net"])
        self.assertEqual((result["certs"], result["tls"]), ([], []))
        self.assertEqual(self.server.connections, 2)  # is the port open, and one handshake

    def test_your_own_host_is_enumerated(self):
        result = self.scan(self.own, own_record=True)
        self.assertNotIn("third_party", result)
        self.assertEqual({row["tls_version"] for row in result["tls"]}, {"TLS1.2", "TLS1.3"})
        self.assertEqual(result["certs"][0]["dns_names"], ["own.example.com"])
        self.assertGreater(self.server.connections, 20)

    def test_a_service_behind_an_alias_is_still_enumerated(self):
        result = self.scan(self.other, own_record=False)
        self.assertNotIn("third_party", result)
        self.assertEqual(result["certs"][0]["dns_names"], ["app.other.net", "*.other.net"])

    def test_a_second_address_only_shows_who_answers(self):
        self.assertIsNone(self.scan(self.own, own_record=True, full=False))
        self.assertEqual(self.server.connections, 2)

    def test_a_port_that_does_not_speak_tls_is_reported_without_results(self):
        result = self.scan(None, own_record=True)
        self.assertEqual((result["certs"], result["tls"]), ([], []))
        self.assertTrue(result["errors"])
        # Is the port open, an ordinary handshake and a plain TLS 1.2 hello: no need to insist with every version.
        self.assertLessEqual(self.server.connections, 3)


if __name__ == "__main__":
    unittest.main()
