"""Subdomain discovery for domains you own, with the source of every name kept.

Authoritative exports are complete for the zones they cover. External sources
(Certificate Transparency, subfinder, PTR sweeps, word lists) only add names that
no export covered: those are the forgotten ones.
"""
import http.client
import ipaddress
import json
import random
import re
import shutil
import socket
import string
import subprocess
import time
import urllib.parse
import urllib.request
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import dns.exception
import dns.flags
import dns.message
import dns.nameserver
import dns.query
import dns.rdatatype
import dns.resolver
import dns.reversename
import dns.zone

from dns_tool.imports import rows
from dns_tool.store import normal_name

CRTSH = "https://crt.sh/"
CERTSPOTTER = "https://api.certspotter.com/v1/issuances"
FETCH_ERRORS = (OSError, ValueError, http.client.HTTPException)
CDN_SUFFIXES = {
    "cloudfront.net": "CloudFront", "akamaiedge.net": "Akamai", "edgekey.net": "Akamai",
    "edgesuite.net": "Akamai", "akamaized.net": "Akamai", "azureedge.net": "Azure CDN",
    "azurefd.net": "Azure Front Door", "fastly.net": "Fastly", "fastlylb.net": "Fastly",
    "cloudflare.net": "Cloudflare", "cdn.cloudflare.net": "Cloudflare",
    "incapdns.net": "Imperva", "impervadns.net": "Imperva", "x.incapdns.net": "Imperva",
    "cachefly.net": "CacheFly", "b-cdn.net": "Bunny", "llnwd.net": "Edgio",
}
# A proxied host has no alias to a CDN: only its addresses show it. https://www.cloudflare.com/ips/ (2026-12-17)
CLOUDFLARE = [ipaddress.ip_network(block) for block in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32")]
# The alias goes first: if it points to itself, every other query fails.
RRTYPES = ("CNAME", "A", "AAAA", "MX", "NS")
WORD = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")
# Endings that no public domain has: appliances and clusters put them in their own certificates.
PRIVATE = {"corp", "home", "internal", "intranet", "invalid", "lan", "local", "localdomain", "localhost",
           "private", "svc", "test"}


def public(address):
    return ipaddress.ip_address(address).is_global


def host_name(text):
    """True for names that can be in DNS: appliances write anything in their certificates."""
    try:
        return bool(normal_name(text))
    except ValueError:
        return False


def inside(addresses, networks):
    return all(any(ipaddress.ip_address(a) in net for net in networks) for a in addresses)


def _yes_no(value, answer):
    return "not checked" if answer is None else "yes" if value else "no"


def fetch(url, query, timeout, kind=list):
    """JSON document behind a public address. Anything but the expected kind counts as a failure."""
    request = urllib.request.Request(url + ("?" + urllib.parse.urlencode(query) if query else ""),
                                     headers={"User-Agent": "cnsa-scan/1.0"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.load(response)
    if not isinstance(data, kind):
        raise ValueError(f"unexpected answer: {str(data)[:80]}")
    return data


class OwnServer(dns.nameserver.Do53Nameserver):
    """Server of a zone that answers thousands of questions through a few sockets.

    dnspython opens one for each question. Routers and firewalls remember every one for a while: after some 4,500 names
    in a row nobody outside answered, not even for the rest of the scan.
    """
    free = []  # open sockets that no question is using; all servers share them, so there is one per thread at most

    def query(self, request, timeout, source, source_port, max_size, **options):
        if max_size:  # the answer did not fit: over TCP
            return super().query(request, timeout, source, source_port, max_size, **options)
        try:
            sock = self.free.pop()
        except IndexError:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
        try:  # a late answer to an earlier question may arrive first: it is ignored
            return dns.query.udp(request, self.address, timeout, self.port, sock=sock, raise_on_truncation=True,
                                 ignore_errors=True, ignore_unexpected=True)
        finally:
            self.free.append(sock)


class Discovery:
    def __init__(self, domains, resolvers=None, timeout=5.0, workers=20, log=print):
        self.domains = tuple(domains)
        self.resolver = dns.resolver.Resolver(configure=not resolvers)
        if resolvers:
            self.resolver.nameservers = list(resolvers)
        self.resolver.lifetime = timeout
        self.resolver.timeout = timeout / 3  # a lost packet is asked again
        self.workers = workers
        self.log = log
        self.names = {}       # fqdn -> {"sources": set(), "export": {rrtype,...}, "proxied": bool}
        self.children = set() # delegated zones found inside the domains
        self.checked = set()  # names already asked for a delegation
        self.wildcards = {}   # zone -> records that a random label returns
        self.servers = {}     # zone -> resolver that asks the servers of that zone
        self.certspotter_read = {}  # domain -> last certificate read there
        self.crtsh_lost = 0   # seconds spent on crt.sh questions that failed
        self.transfers = []   # one row per zone and name server asked for a zone transfer
        self.notes = []

    # ----------------------------------------------------------------- scope
    def zone_of(self, name):
        """The closest zone, domain or delegated child, that holds this name."""
        return max((z for z in (*self.domains, *self.children) if name == z or name.endswith("." + z)),
                   key=len, default=None)

    def other_owner(self, cert):
        """True when a certificate names public hosts and none of them is in your domains."""
        if cert["issuer"] == cert["subject"]:
            return False  # self-signed: a factory default says nothing about who holds the address
        names = [n.removeprefix("*.") for n in cert["dns_names"]]
        names = [n for n in names if "." in n and n.rsplit(".", 1)[1] not in PRIVATE]
        return bool(names) and not any(map(self.zone_of, names))

    def add(self, raw, source, rrtype=None, proxied=False):
        try:
            name = normal_name(raw)
        except ValueError:
            return None
        wildcard = raw.strip().startswith("*.")
        if wildcard:
            source += ":wildcard"
        if not self.zone_of(name):
            return None
        entry = self.names.setdefault(name, {"sources": set(), "export": set(), "proxied": False})
        entry["sources"].add(source)
        if rrtype:
            entry["export"].add(rrtype)
        entry["proxied"] |= bool(proxied)
        return name

    # --------------------------------------------------------------- sources
    def seed(self):
        for d in self.domains:
            self.add(d, "scope")
            self.add("www." + d, "scope")

    def zone_file(self, spec):
        origin, _, filename = spec.partition("=")
        origin = normal_name(origin)
        zone = dns.zone.from_text(Path(filename).read_text(encoding="utf-8-sig"), origin=origin + ".",
                                  relativize=False, check_origin=False, allow_include=False)
        for name, rdataset in zone.iterate_rdatasets():
            self.add(name.to_text(), "zone:" + Path(filename).name,
                     dns.rdatatype.to_text(rdataset.rdtype))

    def dns_export(self, path):
        for row in rows(Path(path)):
            raw = row.get("fqdn") or row.get("name") or row.get("Name") or ""
            if raw.startswith(r"\052."):
                raw = "*" + raw[4:]
            proxied = row.get("proxied") in (True, "true", "True", "1")
            self.add(raw, "export:" + Path(path).name, (row.get("type") or row.get("Type") or "OWNER").upper(),
                     proxied)

    def previous(self, path):
        """Start from an earlier scan: its names and how far it read Certspotter. Returns the state of each name."""
        # The file protects spreadsheets with a quote before names that look like a formula.
        states = {row["hostname"].removeprefix("'"): row["state"] for row in rows(Path(path))}
        for name in states:
            self.add(name, "previous-scan")
        saved = Path(path).with_name("discovery.json")
        if saved.exists():
            self.certspotter_read = json.loads(saved.read_text(encoding="utf-8")).get("certspotter", {})
        return states

    def crtsh(self, zones, timeout=90):
        """Every certificate of each zone. crt.sh answers 502 under load: what fails goes back to the queue."""
        queue, lost = deque((zone, {}, 1) for zone in zones), []
        while queue:
            zone, only, attempt = queue.popleft()
            if self.crtsh_lost > 900:
                lost.append(zone)
                continue
            started = time.monotonic()
            try:
                data = fetch(CRTSH, {"q": "%." + zone, "output": "json", **only}, timeout)
            except FETCH_ERRORS as exc:
                self.log(f"crt.sh {zone}: attempt {attempt} failed: {exc}")
                if attempt == 6:
                    lost.append(zone)
                else:
                    queue.append((zone, only, attempt + 1))
                    time.sleep(10 * attempt)
                self.crtsh_lost += time.monotonic() - started
                continue
            names = {value.strip() for item in data for value in str(item.get("name_value", "")).split("\n")}
            count = sum(bool(self.add(name, "ct:crt.sh")) for name in names)
            self.log(f"crt.sh {zone}: {count} names on {len(data)} certificates")
            # Answers are cut at about 5,000 certificates and lose the newest: ask for the current ones apart.
            if len(data) > 4000 and not only:
                queue.append((zone, {"exclude": "expired"}, 1))
        if lost:
            self.notes.append("crt.sh unavailable for " + ", ".join(z for z in zones if z in lost)
                              + "; CT coverage incomplete")

    def certspotter(self, timeout=60):
        """Current certificates issued since the previous scan: without a key it allows some ten questions an hour."""
        queue = deque(self.domains)
        while queue:
            query = {"domain": queue[0], "include_subdomains": "true", "expand": "dns_names"}
            if queue[0] in self.certspotter_read:
                query["after"] = self.certspotter_read[queue[0]]
            try:
                page = fetch(CERTSPOTTER, query, timeout)
            except FETCH_ERRORS as exc:
                self.notes.append(f"Certspotter stopped answering ({exc}); current certificates not read to the end "
                                  "for: " + ", ".join(sorted(queue)))
                return
            domain = queue.popleft()
            for item in page:
                for name in item.get("dns_names", []):
                    self.add(name, "ct:certspotter")
            self.log(f"Certspotter {domain}: {len(page)} certificates")
            if page:
                self.certspotter_read[domain] = page[-1]["id"]
            if len(page) >= 100:  # full page: there is more
                queue.append(domain)

    def subfinder(self):
        binary = shutil.which("subfinder")
        if not binary:
            self.notes.append("subfinder not installed; passive aggregation skipped")
            return
        for domain in self.domains:
            try:
                out = subprocess.run([binary, "-d", domain, "-silent", "-json"],
                                     capture_output=True, text=True, timeout=600).stdout
            except (OSError, subprocess.SubprocessError) as exc:
                self.notes.append(f"subfinder failed for {domain}: {exc}")
                continue
            for line in out.splitlines():
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                self.add(item.get("host", ""), "subfinder:" + str(item.get("source", "?")))

    def wordlist(self, path, zones):
        words = {w.strip().lower() for w in Path(path).read_text(encoding="utf-8").splitlines()}
        words = sorted(filter(WORD.fullmatch, words))
        skipped = [z for z in zones if z in self.wildcards]
        if skipped:
            self.notes.append("wildcard zones skipped for brute force: " + ", ".join(skipped))
        for zone in (z for z in zones if z not in self.wildcards):
            servers = self._own_servers(zone)
            candidates = [n for n in (f"{w}.{zone}" for w in words) if n not in self.names]
            self.log(f"brute force: {len(candidates)} candidates on {zone}")
            with ThreadPoolExecutor(self.workers) as pool:
                answers = list(pool.map(lambda name: self._exists(name, servers), candidates))
            for name, exists in zip(candidates, answers):
                if exists:
                    self.add(name, "bruteforce")
            if lost := answers.count(None):
                self.notes.append(f"{lost} of {len(candidates)} word list queries on {zone} got no answer; "
                                  "names may be missing")

    def _own_servers(self, zone):
        """Resolver that asks the servers of the zone: a word list should not go through a public one."""
        if zone not in self.servers:
            own = dns.resolver.Resolver(configure=False)
            own.rotate, own.lifetime, own.timeout = True, self.resolver.lifetime, self.resolver.timeout
            own.nameservers = [OwnServer(a.to_text(), self.resolver.port) for server in self._lookup(zone, "NS") or []
                               for a in self._lookup(server.target, "A") or []]
            self.servers[zone] = own if own.nameservers and self._exists(zone, own) else self.resolver
        return self.servers[zone]

    def _denied(self, name):
        """True when a name that the resolver answers without records does not exist.

        With DNSSEC on Cloudflare, a resolver that checks signatures says that any name exists. The servers of the zone,
        asked without DNSSEC, tell the truth.
        """
        parents = (name.split(".", n)[n] for n in range(1, name.count(".")))
        zone = self.zone_of(name) or next((p for p in parents if self._lookup(p, "NS")), None)
        return zone is not None and self._exists(name, self._own_servers(zone)) is False

    def _exists(self, name, resolver):
        """True or False when DNS knows, None when nobody answers."""
        try:
            resolver.resolve(name, "A", raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            return bool(self._broken_alias(exc))
        except (dns.exception.DNSException, OSError):
            return None
        return True

    def _lookup(self, name, rrtype):
        """Records as a list, empty when there are none, None when nobody answers."""
        try:
            return list(self.resolver.resolve(name, rrtype))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except (dns.exception.DNSException, OSError):
            return None

    def transfer(self, zones, external=True):
        """Ask each name server of each zone, once, for the whole zone (AXFR). Only its secondaries should get it."""
        pairs = []
        for zone in zones:
            servers = sorted({r.target.to_text().rstrip(".").lower() for r in self._lookup(zone, "NS") or []})
            if not servers:
                self.notes.append(f"zone transfer not checked on {zone}: its name servers were not found")
            pairs += [(zone, server) for server in servers]
        with ThreadPoolExecutor(self.workers) as pool:
            answers = list(pool.map(lambda pair: self._axfr(*pair, external), pairs))
        results = {}
        for (zone, server), (address, result, detail, names) in zip(pairs, answers):
            count = len({name for name in (self.add(raw, "axfr:" + server) for raw in names) if name})
            self.transfers.append({"zone": zone, "server": server, "address": address, "result": result,
                                   "names": count, "detail": detail})
            results.setdefault(zone, Counter())[result] += 1
        for zone, total in results.items():
            self.log(f"zone transfer {zone}: " + ("WARNING: " if total["open"] else "")
                     + ", ".join(f"{number} {result}" for result, number in sorted(total.items())))

    def _axfr(self, zone, server, external):
        """Address asked, result, detail and names received."""
        address = next((r.to_text() for r in self._lookup(server, "A") or []), "")
        if not address or external and not public(address):
            return address, "not checked", "no public IPv4 address" if external else "no IPv4 address", set()
        names, records, error = set(), 0, None
        try:
            for message in dns.query.xfr(address, zone, relativize=False, port=self.resolver.port,
                                         timeout=self.resolver.lifetime, lifetime=30):
                names.update(rrset.name.to_text() for rrset in message.answer)
                records += sum(rrset.rdtype != dns.rdatatype.SOA for rrset in message.answer)
        except (dns.exception.DNSException, EOFError, OSError) as exc:
            error = exc
        detail = f"{type(error).__name__}: {error}" if error else ""
        if records or not error:  # a copy cut halfway was allowed all the same
            return address, "open", detail and "incomplete: " + detail, names
        silent = isinstance(error, (dns.exception.Timeout, OSError)) and not isinstance(error, ConnectionResetError)
        return address, "no answer" if silent else "refused", detail, set()

    def ptr_sweep(self, cidrs):
        addresses = []
        for cidr in cidrs:
            network = ipaddress.ip_network(cidr, strict=False)
            if network.num_addresses > 65536:
                self.notes.append(f"{cidr} larger than /16; PTR sweep skipped")
                continue
            addresses.extend(network.hosts())
        self.log(f"PTR sweep: {len(addresses)} addresses")
        with ThreadPoolExecutor(self.workers) as pool:
            for address, names in zip(addresses, pool.map(self._ptr, addresses)):
                for name in names:
                    self.add(name, "ptr:" + str(address))

    def _ptr(self, address):
        try:
            return [r.target.to_text() for r in self.resolver.resolve(dns.reversename.from_address(str(address)), "PTR")]
        except (dns.exception.DNSException, OSError):
            return []

    # ------------------------------------------------------------ child zones
    def find_children(self):
        """Delegated zones at or above every known name. Returns the ones not seen before."""
        levels = set()
        for name in self.names:
            labels = name.removeprefix("*.").split(".")
            levels.update(".".join(labels[i:]) for i in range(len(labels)))
        levels = sorted(n for n in levels - self.checked if self.zone_of(n) and n not in self.domains)
        self.checked.update(levels)
        with ThreadPoolExecutor(self.workers) as pool:
            found = [n for n, delegated in zip(levels, pool.map(self._delegated, levels)) if delegated]
        for zone in found:
            self.log(f"child zone: {zone}")
            self.children.add(zone)
            self.add(zone, "delegation")
        return found

    def _delegated(self, name):
        try:
            answer = self.resolver.resolve(name, "NS")
        except (dns.exception.DNSException, OSError):
            return False
        return answer.canonical_name == answer.qname  # not the servers behind an alias

    # ------------------------------------------------------------ resolution
    def detect_wildcards(self, zones):
        for zone in zones:
            label = "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
            answer = self._resolve(f"{label}.{zone}")
            if answer["rcode"] == "NOERROR":
                self.wildcards[zone] = answer["records"]
                self.log(f"wildcard zone: {zone} -> {answer['records']}")

    def resolve_all(self):
        names = sorted(n for n, e in self.names.items() if not n.startswith("*.") and "rcode" not in e)
        with ThreadPoolExecutor(self.workers) as pool:
            for name, result in zip(names, pool.map(self._resolve, names)):
                self.names[name].update(result)

    def _resolve(self, name):
        records, rcode, final = {}, "NOERROR", name
        for rrtype in RRTYPES:
            try:
                answer = self.resolver.resolve(name, rrtype)
                records[rrtype] = sorted(r.to_text().rstrip(".").lower() if rrtype in ("CNAME", "NS") else
                                         (r.exchange.to_text().rstrip(".").lower() if rrtype == "MX" else r.to_text())
                                         for r in answer)
                if rrtype in ("A", "AAAA"):
                    final = answer.canonical_name.to_text().rstrip(".").lower()
            except dns.resolver.NXDOMAIN as exc:
                alias = self._broken_alias(exc)
                if alias:
                    records["CNAME"] = alias
                else:
                    rcode = "NXDOMAIN"
                break
            except dns.resolver.NoAnswer:
                continue
            except dns.resolver.NoNameservers:
                rcode = "SERVFAIL"
                break
            except (dns.exception.Timeout, OSError):
                rcode = "TIMEOUT"
                break
        if rcode == "NOERROR" and not records and self._denied(name):
            rcode = "NXDOMAIN"
        return {"records": records, "rcode": rcode, "final": final}  # final: name that holds the address

    @staticmethod
    def _broken_alias(exc):
        """CNAME of the queried name inside an NXDOMAIN answer.

        The code is about the end of the alias chain: with a CNAME, the name
        itself exists and what is gone is its target.
        """
        return sorted(r.target.to_text().rstrip(".").lower()
                      for name, response in exc.responses().items()
                      for rrset in response.answer
                      if rrset.name == name and rrset.rdtype == dns.rdatatype.CNAME
                      for r in rrset)

    # ------------------------------------------------------------------ mail
    def mail(self):
        """SPF, DMARC and CAA of every domain, as the outside sees them."""
        found = {}
        for domain in self.domains:
            mx, caa = self._lookup(domain, "MX"), self._lookup(domain, "CAA")
            found[domain] = {"mx": _yes_no(mx and any(r.exchange.to_text() != "." for r in mx), mx),
                             "spf": self._spf(domain), "dmarc": self._dmarc(domain), "caa": _yes_no(caa, caa)}
        return found

    def _texts(self, name, start):
        """TXT records that begin with ``start``, or None when nobody answers."""
        answer = self._lookup(name, "TXT")
        texts = None if answer is None else [b"".join(r.strings).decode("utf-8", "replace") for r in answer]
        return texts and [t for t in texts if t.lower().startswith(start)]

    def _spf(self, domain):
        records = self._texts(domain, "v=spf1")
        if not records:
            return "not checked" if records is None else "missing"
        if len(records) > 1:
            return "broken: more than one record"
        terms = records[0].split()
        for target in (t[8:] for t in terms if t.lower().startswith("include:") and "%" not in t):
            if self._texts(target, "v=spf1") == []:
                return f"broken: {target} has no SPF record"
        return "ends in " + terms[-1]

    def _dmarc(self, domain):
        records = self._texts("_dmarc." + domain, "v=dmarc1")
        if not records:
            return "not checked" if records is None else "missing"
        policy = re.search(r";\s*p\s*=\s*(\w+)", records[0], re.I)
        return policy.group(1).lower() if policy else "broken: no policy"

    # --------------------------------------------------------- classification
    def classify(self, own_ranges=()):
        networks = [ipaddress.ip_network(c, strict=False) for c in own_ranges]
        for name, entry in self.names.items():
            classes = []
            records = entry.get("records", {})
            zone = self.zone_of(name)
            entry["zone"] = zone
            alias, addresses = records.get("CNAME", []), records.get("A", []) + records.get("AAAA", [])
            entry["cdn"] = self._cdn(alias) or ("Cloudflare" if addresses and inside(addresses, CLOUDFLARE) else None)
            if entry["cdn"]:
                entry["proxied"] = True
            exported = any(s.startswith(("zone:", "export:")) for s in entry["sources"])
            if exported:
                classes.append("in_export")
            elif name not in self.domains:
                classes.append("not_in_export")
            if entry.get("rcode") == "NXDOMAIN":
                classes.append("stale" if exported else "dead")
            if not exported and "rcode" in entry and records == self.wildcards.get(zone):
                classes.append("wildcard_answer")
            if any(target == name or self._nxdomain(target) for target in alias) or (
                    self._cdn(alias) and not addresses and entry["rcode"] == "NOERROR"):
                classes.append("dangling_cname")
            if name in self.children:
                classes.append("delegation")
                if not all(self._authoritative(server, name) for server in records.get("NS", [])):
                    classes.append("lame_ns")
            if networks and addresses and not inside(addresses, networks):
                classes.append("out_of_range")
            entry["classes"] = sorted(set(classes))

    def _nxdomain(self, target):
        try:
            self.resolver.resolve(target, "A")
        except dns.resolver.NXDOMAIN:
            return True
        except dns.resolver.NoAnswer:
            return self._denied(target)
        except (dns.exception.DNSException, OSError):
            return False
        return False

    def _authoritative(self, server, zone):
        try:
            addresses = [r.to_text() for r in self.resolver.resolve(server, "A")]
            query = dns.message.make_query(zone, "SOA")
            reply = dns.query.udp(query, addresses[0], timeout=self.resolver.timeout, port=self.resolver.port)
            return bool(reply.flags & dns.flags.AA)
        except (dns.exception.DNSException, OSError, IndexError):
            return False

    def _cdn(self, cnames):
        for target in cnames:
            for suffix, provider in CDN_SUFFIXES.items():
                if target == suffix or target.endswith("." + suffix):
                    return provider
        return None

    # ---------------------------------------------------------------- output
    def discovered_apexes(self, extra_names):
        """Registrable domains outside scope seen on certificates (candidate forgotten apexes)."""
        found = set()
        for raw in extra_names:
            try:
                name = normal_name(raw)
            except ValueError:
                continue
            if self.zone_of(name):
                continue
            labels = name.split(".")
            # fable: no public-suffix list; two labels, three for ccTLD second levels.
            take = 3 if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in {
                "co", "com", "org", "net", "ac", "gov", "edu", "or", "ne"} else 2
            found.add(".".join(labels[-take:]))
        return sorted(found)

    def report(self):
        return {
            "domains": list(self.domains),
            "wildcards": self.wildcards,
            "certspotter": self.certspotter_read,
            "zone_transfers": self.transfers,
            "notes": self.notes,
            "names": {name: {"zone": e.get("zone"), "sources": sorted(e["sources"]),
                             "export_types": sorted(e["export"]), "records": e.get("records", {}),
                             "rcode": e.get("rcode"), "cdn": e.get("cdn"), "proxied": e["proxied"],
                             "classes": e.get("classes", [])}
                      for name, e in sorted(self.names.items())},
        }
