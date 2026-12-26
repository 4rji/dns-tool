"""Web fingerprint: the software behind every web service, as its home page gives it away.

It does what a browser does when somebody opens the address, and nothing else: one GET of the home page, the redirects
that stay on the same service and the icon. It never logs in, follows links or tries other paths.
signatures/web.yaml says how to recognize each product.
"""
import base64
import csv
import html
import http.client
import io
import json
import re
import socket
import ssl
import time
import urllib.parse
import zlib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

import yaml
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from dns_tool.reports import cell

from .handshake import HandshakeError, certificate

SIGNATURES = Path(__file__).resolve().parents[1] / "signatures" / "web.yaml"
VERSION = r"(\d+(?:\.\d+)+(?:[a-z](?![a-z]))?)"
AGENT = "Mozilla/5.0 (compatible; cnsa-scan/1.0)"
SIZE = 512 * 1024  # bytes read of each answer: what tells the software comes early
HOPS = 5           # redirects followed inside one service
MAIL_PORTS = {25, 110, 143, 389, 465, 587, 636, 993, 995}
DEFAULT_PORT = {"https": 443, "http": 80}
IMAGES = (b"\x00\x00\x01\x00", b"\x89PNG", b"GIF8", b"\xff\xd8\xff", b"RIFF", b"BM", b"<svg", b"<?xml")
BROWSER_CHECK = {"cf-mitigated", "x-amzn-waf-action"}  # headers of a challenge that hides the site
MINOR = ("Library", "Third-party service")  # they say little about the server
COLUMNS = ("fqdn", "ip", "port", "layer", "url", "status", "redirects_to", "title", "software", "icon", "cookies", "note")
# With limits: a page made on purpose must not keep a scan busy.
TITLE = re.compile(r"<title[^>]{0,200}>([^<]{1,2000})", re.I)
TAG = re.compile(r"<(meta|link)\s([^>]{1,2000})", re.I)
ATTRIBUTE = re.compile(r"""([\w:-]{1,40})\s{0,9}=\s{0,9}(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))""")
REFRESH = re.compile(r"\s*([0-5])(?:\.\d*)?\s*[;,]\s*url\s*=\s*[\"']?([^\"']+)", re.I)
CHARSET = re.compile(r"charset\s*=\s*[\"']?([\w-]+)", re.I)


class OtherOwner(Exception):
    """The address answers with a certificate that is not yours. The argument is the list of names in it."""


class Host(NamedTuple):
    fqdn: str
    ip: str
    layer: str
    own_record: bool  # as in the TLS scan: the certificate there should be yours
    ports: list       # (port, scheme), the ones with TLS first: the certificate tells whose address it is


def clean(text, size=200):
    """One printable line: servers write anything in their titles and headers."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())[:size]


def label(item):
    return f"{item['name']} {item['version']}".strip()


def icon_hash(data):
    """MurmurHash3 as Shodan counts it (http.favicon.hash): the same number on two hosts is the same icon."""
    data, mask = base64.encodebytes(data), 0xffffffff
    value, end = 0, len(data) & ~3

    def mix(block):
        block = int.from_bytes(block, "little") * 0xcc9e2d51 & mask
        return ((block << 15 | block >> 17) & mask) * 0x1b873593 & mask

    for i in range(0, end, 4):
        value ^= mix(data[i:i + 4])
        value = ((value << 13 | value >> 19) & mask) * 5 + 0xe6546b64 & mask
    value ^= mix(data[end:]) ^ len(data)
    for shift, factor in ((16, 0x85ebca6b), (13, 0xc2b2ae35), (16, 1)):
        value = (value ^ value >> shift) * factor & mask
    return value - (value >> 31 << 32)


# --------------------------------------------------------------- signatures
def _list(value):
    return [value] if isinstance(value, str) else list(value)


class Signatures:
    """The products of signatures/web.yaml. A mistake there is a ValueError with the name of the product."""

    def __init__(self, path=SIGNATURES):
        self.category, self.implies, self.rules = {}, {}, []
        try:
            groups = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
            products = [(name, category, clues) for category, group in groups.items() for name, clues in group.items()]
        except (OSError, AttributeError, yaml.YAMLError) as exc:
            raise ValueError(f"{path}: {exc}") from exc
        for name, category, clues in products:
            try:
                self._add(name, category, **clues)
            except (re.error, AttributeError, TypeError, ValueError) as exc:
                raise ValueError(f"{path}: {name}: {exc}") from exc
        if unknown := {x for others in self.implies.values() for x in others} - self.category.keys():
            raise ValueError(f"{path}: implied products that are not in the file: {', '.join(sorted(unknown))}")

    def _add(self, name, category, *, implies=(), headers=None, cookie=(), generator=(), title=(), html=()):
        if name in self.category:
            raise ValueError("it is in the file twice")
        self.category[name], self.implies[name] = category, _list(implies)
        for header, patterns in (headers or {}).items():
            self.rules += [(name, "header", header.lower(), self._compile(p, re.I)) for p in _list(patterns)]
        for clue, patterns, flags in (("cookie", cookie, re.I), ("generator", generator, re.I), ("title", title, re.I),
                                      ("html", html, 0)):
            for rule in (self._compile(p, flags) for p in _list(patterns)):
                if rule.search(""):
                    raise ValueError(f"the pattern {rule.pattern!r} matches any page")
                self.rules.append((name, clue, "", rule))

    @staticmethod
    def _compile(pattern, flags):
        return re.compile(pattern.replace("%v", VERSION), flags)

    def match(self, page):
        """{product: (version, clue)} of one answer."""
        texts = {"cookie": page.cookies, "generator": page.generators, "title": [page.title], "html": [page.text]}
        found = {}
        for name, clue, header, pattern in self.rules:
            if name in found and (found[name][0] or not pattern.groups):
                continue  # it can only add the version
            for text in page.headers.get(header, ()) if header else texts[clue]:
                if hit := pattern.search(text):
                    version = next(filter(None, hit.groups()), "")
                    if version or name not in found:
                        found[name] = version, clean(f"header {header}: {text}" if header else f"{clue}: {hit[0]}", 120)
                    break
        return found

    def software(self, pages):
        """Everything that the answers of one service give away, in the order of the file."""
        found = {}
        for page in pages:
            for name, (version, clue) in self.match(page).items():
                if name not in found or version and not found[name][0]:
                    found[name] = version, clue
        queue = list(found)
        for name in queue:
            for other in self.implies[name]:
                if other not in found:
                    found[other] = "", f"comes with {name}"
                    queue.append(other)
        return [{"name": name, "version": found[name][0], "category": category, "clue": found[name][1], "order": order}
                for order, (name, category) in enumerate(self.category.items()) if name in found]


# --------------------------------------------------------------------- HTTP
class Page:
    """What one answer says. The values of the cookies are only sent back on the way, never written."""

    def __init__(self, url, status, headers, body):
        self.url, self.status, self.body = url, status, body
        self.headers, self.cookies, self.generators, self.icons, location = {}, {}, [], [], ""
        for name, value in headers:
            if name.lower() == "set-cookie":
                name, _, value = value.partition(";")[0].partition("=")
                self.cookies[clean(name)] = value.strip()
            else:
                self.headers.setdefault(name.lower(), []).append(clean(value, 300))
                location = value.strip() if name.lower() == "location" else location
        declared = CHARSET.search(" ".join(self.headers.get("content-type", [])) + body[:2048].decode("latin-1"))
        try:
            self.text = body.decode(declared[1] if declared else "utf-8", "replace")
        except (LookupError, ValueError):
            self.text = body.decode("utf-8", "replace")
        title = TITLE.search(self.text)
        self.title = clean(html.unescape(title[1])) if title and not 300 <= status < 400 else ""
        refresh = self.headers.get("refresh", [])[:1]
        for tag in TAG.finditer(self.text):
            values = {m[1].lower(): html.unescape(m[2] or m[3] or m[4] or "") for m in ATTRIBUTE.finditer(tag[2])}
            if "icon" in values.get("rel", "").lower().split():
                self.icons.append(values.get("href", ""))
            elif values.get("name", "").lower() == "generator":
                self.generators.append(clean(values.get("content", "")))
            elif values.get("http-equiv", "").lower() == "refresh" and (
                    self.text.rfind("<noscript", 0, tag.start()) <= self.text.rfind("</noscript", 0, tag.start())):
                refresh.append(values.get("content", ""))
        moved = [location] if location and 300 <= status < 400 else [m[2] for m in map(REFRESH.match, refresh) if m]
        try:
            self.next = urllib.parse.urldefrag(urllib.parse.urljoin(url, moved[0].strip()))[0] if moved else ""
        except ValueError:  # not an address
            self.next = moved[0]


class _Stream(io.RawIOBase):
    """A connection that has to finish by a given moment, however slowly the server sends."""

    def __init__(self, sock, end):
        self.sock, self.end = sock, end

    def makefile(self, *_):
        return io.BufferedReader(self, 65536)

    def readable(self):
        return True

    def readinto(self, buffer):
        self.sock.settimeout(_left(self.end))
        return self.sock.recv_into(buffer)


def _left(end):
    if (left := end - time.monotonic()) <= 0:
        raise TimeoutError
    return left


def origin(url):
    """(scheme, host, port) of an address, or None if it is not one."""
    try:
        parts = urllib.parse.urlsplit(url)
        return parts.scheme, (parts.hostname or "").rstrip("."), parts.port or DEFAULT_PORT.get(parts.scheme)
    except ValueError:
        return None


def _reason(exc):
    if isinstance(exc, TimeoutError):
        return "no answer in time"
    if isinstance(exc, ConnectionError):
        return "it closed the connection"
    if isinstance(exc, ssl.SSLError):
        return clean(f"TLS failed: {exc.reason or exc}")
    return clean(f"not a web answer: {type(exc).__name__} {exc}")


class Visitor:
    """Opens the home pages. ``other_owner`` tells if a certificate belongs to another organization."""

    def __init__(self, signatures, other_owner, binary, timeout):
        self.signatures, self.other_owner, self.binary, self.timeout = signatures, other_owner, binary, timeout
        self.owners = {}  # certificate -> names of the other organization, or nothing if it is yours
        # It has to see whatever the server has, old versions and wrong certificates included. Nothing private is sent.
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.check_hostname, self.context.verify_mode = False, ssl.CERT_NONE
        self.context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        self.context.set_ciphers("ALL:@SECLEVEL=0")
        self.context.options |= ssl.OP_LEGACY_SERVER_CONNECT
        self.context.set_alpn_protocols(["http/1.1"])

    def visit(self, host):
        """One row per web service of the host. An address of somebody else gives one row that says so, and is left alone."""
        rows = []
        for port, scheme in host.ports:
            base = {"fqdn": host.fqdn, "ip": host.ip, "port": port, "layer": host.layer}
            try:
                row = self._service(host, port, scheme)
            except OtherOwner as exc:
                return [*rows, {**base, "other_owner": exc.args[0]}]
            except Exception as exc:  # one odd server must not cost the whole scan
                row = {"note": clean(f"{type(exc).__name__}: {exc}")}
            if row:
                rows.append(dict.fromkeys(COLUMNS, "") | {"status": None, "software": [], "icon": None, "cookies": [],
                                                          "answers": []} | base | row)
        return rows

    def _service(self, host, port, scheme):
        """What answers on one port, or None if it is closed."""
        end = time.monotonic() + 5 * self.timeout
        try:
            sock = socket.create_connection((host.ip, port), min(self.timeout, 3.0))
        except OSError:
            return None
        home = f"{scheme}://{host.fqdn}{'' if port == DEFAULT_PORT[scheme] else f':{port}'}/"
        url, pages, cookies, elsewhere, note = home, [], {}, "", ""
        try:
            while url and len(pages) <= HOPS and url not in [p.url for p in pages]:
                pages.append(self._get(host, port, scheme, url, cookies, end, sock))
                cookies |= pages[-1].cookies
                url, sock = pages[-1].next, None
                if url and origin(url) != origin(home):
                    url, elsewhere = "", url
        except (OSError, http.client.HTTPException) as exc:
            note = _reason(exc)
        row = {"url": home, "note": note}
        if not pages:
            return row
        last, software = pages[-1], self.signatures.software(pages)
        hidden = BROWSER_CHECK & last.headers.keys() or any(s["name"] == "Anubis" for s in software)
        if hidden:
            row["note"] = "it asks for a browser check, so the site behind it was not seen"
        return {**row, "status": last.status, "redirects_to": clean(elsewhere, 300), "title": last.title,
                "software": software, "cookies": sorted(cookies),
                "icon": None if elsewhere or hidden or note else self._icon(host, port, scheme, last, cookies, end),
                "answers": [{"url": clean(p.url, 300), "status": p.status, "headers": p.headers} for p in pages]}

    def _icon(self, host, port, scheme, page, cookies, end):
        try:
            own = [u for u in (urllib.parse.urljoin(page.url, i) for i in page.icons if i) if origin(u) == origin(page.url)]
            icon = self._get(host, port, scheme, own[0] if own else urllib.parse.urljoin(page.url, "/favicon.ico"), cookies, end)
        except (OSError, ValueError, http.client.HTTPException):
            return None
        whole = len(icon.body) < SIZE and icon.body.lstrip().startswith(IMAGES)
        return icon_hash(icon.body) if icon.status == 200 and whole else None

    def _get(self, host, port, scheme, url, cookies, end, sock=None):
        """One request, over a connection of its own to the address that DNS gave."""
        parts = urllib.parse.urlsplit(url)
        path = urllib.parse.quote((parts.path or "/") + ("?" + parts.query if parts.query else ""), "/%:=&?~+!$,;'()*[]@|")
        request = "\r\n".join([
            f"GET {path} HTTP/1.1", f"Host: {parts.netloc.rpartition('@')[2]}", f"User-Agent: {AGENT}", "Accept: text/html,*/*",
            "Accept-Encoding: identity", *(["Cookie: " + "; ".join(f"{k}={v}" for k, v in cookies.items())] if cookies else []),
            "Connection: close", "", ""]).encode("latin-1", "replace")
        with sock or socket.create_connection((host.ip, port), min(self.timeout, 3.0)) as sock:
            sock.settimeout(min(self.timeout, _left(end)))
            if scheme == "http":
                return self._read(sock, url, request, end)
            with self.context.wrap_socket(sock, server_hostname=host.fqdn) as tls:
                if host.own_record and (names := self._other_names(tls.getpeercert(True))):
                    raise OtherOwner(names)
                return self._read(tls, url, request, end)

    def _other_names(self, der):
        if der not in self.owners:
            try:
                cert = certificate(self.binary, ssl.DER_cert_to_PEM_cert(der))
                self.owners[der] = cert["dns_names"] if self.other_owner(cert) else []
            except HandshakeError:
                self.owners[der] = []
        return self.owners[der]

    @staticmethod
    def _read(sock, url, request, end):
        sock.sendall(request)
        answer, body = http.client.HTTPResponse(_Stream(sock, end)), b""
        answer.begin()
        try:
            while len(body) < SIZE and (part := answer.read1(65536)):
                body += part
        except (OSError, http.client.HTTPException):
            pass  # cut halfway: what arrived still counts
        if body[:2] == b"\x1f\x8b" or answer.headers.get("content-encoding", "").lower() in ("gzip", "deflate"):
            try:  # some servers compress without being asked
                body = zlib.decompressobj(47).decompress(body, 4 * SIZE)
            except zlib.error:
                pass
        return Page(url, answer.status, answer.getheaders(), body)


# --------------------------------------------------------------------- scan
def hosts(targets, http_ports, results=None):
    """The web ports of each host of a scan. After its TLS part, only the ports where that found TLS."""
    tls = {(r["fqdn"], r["ip"], r["port"]) for r in results or () if r["certs"] or r["tls"]}
    taken = {(r["fqdn"], r["ip"]) for r in results or () if "third_party" in r}
    found = {}
    for t in targets:
        if not t.full or (t.fqdn, t.ip) in taken:
            continue
        # A CDN gives the same site on all its ports.
        plain = [] if t.layer == "origin" else [p for p in http_ports if t.layer != "edge" or p == 80]
        host = found.setdefault((t.fqdn, t.ip, t.layer), Host(t.fqdn, t.ip, t.layer, t.own_record, [(p, "http") for p in plain]))
        if t.port not in MAIL_PORTS and (t.layer != "edge" or t.port == 443) and (
                results is None or (t.fqdn, t.ip, t.port) in tls):
            host.ports.insert(len(host.ports) - len(plain), (t.port, "https"))
    return [host for host in found.values() if host.ports]


def scan(found, visitor, workers, log):
    """Visit every host. Returns its web services and the addresses that answer for another organization."""
    services, others = [], []
    with ThreadPoolExecutor(workers) as pool:
        for row in (row for rows in pool.map(visitor.visit, found) for row in rows):
            if "other_owner" in row:
                others.append(row)
                log(f"  {row['fqdn']}:{row['port']} WARNING: {row['ip']} answers for {row['other_owner'][0]}")
                continue
            services.append(row)
            seen = ", ".join(map(label, row["software"])) or row["title"]
            log("  " + " ".join(filter(None, (f"{row['fqdn']}:{row['port']}", str(row["status"] or ""), seen,
                                              f"-> {row['redirects_to']}" if row["redirects_to"] else "",
                                              f"({row['note']})" if row["note"] else ""))))
    return services, others


def redirect_hosts(services):
    """Names of the other places where these services send the visitor."""
    return {place[1] for place in (origin(row["redirects_to"]) for row in services) if place and place[1]}


def by_host(services):
    """{name: its web services as the public sees them}, the one with TLS on 443 first."""
    found = {}
    for row in sorted(services, key=lambda r: (r["port"] != 443, r["url"].startswith("http:"), r["port"])):
        if row["status"] and row["layer"] != "origin":
            found.setdefault(row["fqdn"], []).append(row)
    return found


def merged(rows):
    """The software of several services of one host, each product once and with its version if any of them tells it."""
    found = {}
    for item in (item for row in rows for item in row["software"]):
        if item["name"] not in found or item["version"] and not found[item["name"]]["version"]:
            found[item["name"]] = item
    return sorted(found.values(), key=lambda item: item["order"])


# ------------------------------------------------------------------ results
def write(folder, services, others, about):
    """web.json has everything, web.csv has one row per service and web.html is the page to look at."""
    folder.mkdir(parents=True, exist_ok=True)
    services = sorted(services, key=lambda r: (r["fqdn"].split(".")[::-1], r["layer"] == "origin",
                                               r["port"] not in (443, 80), -r["port"]))
    (folder / "web.json").write_text(json.dumps({**about, "services": services, "other_organizations": others}, indent=2,
                                                ensure_ascii=False) + "\n", encoding="utf-8")
    with (folder / "web.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, COLUMNS)
        writer.writeheader()
        for row in services:
            flat = row | {"software": [label(s) for s in row["software"]]}
            writer.writerow({k: cell(flat[k]) for k in COLUMNS})
    groups, totals = {}, {}
    for row in services:
        groups.setdefault((row["fqdn"], row["layer"]), []).append(row)
    rows = [{**{k: group[0][k] for k in ("fqdn", "ip", "layer")}, "services": group, "software": merged(group)}
            for group in groups.values()]
    count = Counter((s["order"], s["category"], s["name"]) for row in rows for s in row["software"])
    for (_, category, name), number in sorted(count.items()):
        totals.setdefault(category, []).append((name, number))
    page = Environment(loader=FileSystemLoader(Path(__file__).parent), autoescape=True, undefined=StrictUndefined,
                       trim_blocks=True, lstrip_blocks=True).get_template("web.html")
    (folder / "web.html").write_text(page.render(rows=rows, others=others, totals=totals, label=label, minor=MINOR, **about),
                                     encoding="utf-8")
