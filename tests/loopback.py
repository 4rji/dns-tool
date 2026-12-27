"""Stand-ins on the loopback interface for what a scan talks to: DNS, certificate logs and TLS servers."""
import json
import socket
import socketserver
import ssl
import subprocess
import threading
import urllib.parse
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset

from cnsa_scan.discover import Discovery


class Service:
    """Runs a socketserver in the background for the length of a ``with`` block."""

    def __init__(self, server):
        self.server = server
        self.address, self.port = server.server_address[:2]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()


class DNS(Service):
    """Answers as a recursive resolver does, from {"name": {"TYPE": [values]}}.

    "*.zone" answers for every name below it. ``drop`` holds how many times a
    query is left without an answer, ``asked`` every query received and
    ``clients`` the sockets they came from.
    """

    def __init__(self, table, address="127.0.0.1", port=0):
        self.table, self.asked, self.drop, self.clients = table, [], Counter(), set()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                data, sock = self.request
                outer.clients.add(self.client_address)
                reply = outer.reply(dns.message.from_wire(data))
                if reply:
                    sock.sendto(reply.to_wire(), self.client_address)

        super().__init__(socketserver.ThreadingUDPServer((address, port), Handler))

    def records(self, name):
        if name in self.table:
            return self.table[name]
        if any(known.endswith("." + name) for known in self.table):
            return {}
        return next((self.table[w] for w in self.table if w.startswith("*.") and name.endswith(w[1:])), None)

    def reply(self, query):
        name = query.question[0].name.to_text().lower().rstrip(".")
        rrtype = dns.rdatatype.to_text(query.question[0].rdtype)
        self.asked.append((name, rrtype))
        if self.drop[name, rrtype]:
            self.drop[name, rrtype] -= 1
            return None
        reply = dns.message.make_response(query)
        reply.flags |= dns.flags.AA
        for _ in range(8):
            records = self.records(name)
            if records is None:
                reply.set_rcode(dns.rcode.NXDOMAIN)
                return reply
            kind = rrtype if rrtype in records else "CNAME"
            if kind not in records:
                return reply
            reply.answer.append(dns.rrset.from_text(name + ".", 300, "IN", kind, *records[kind]))
            if kind == rrtype:
                return reply
            name = records["CNAME"][0].rstrip(".")
        reply.answer.clear()
        reply.set_rcode(dns.rcode.SERVFAIL)
        return reply

    def discovery(self, *domains, timeout=1.5):
        """A collector that sends its DNS questions here."""
        found = Discovery(domains, [self.address], timeout=timeout, workers=4, log=lambda *_: None)
        found.resolver.port = self.port
        return found


class Transfers(Service):
    """Zone transfers over TCP, next to a DNS stand-in, chosen by a function of the zone.

    It returns the records between the two SOA, an rcode to refuse with, or None to hang up. ``cut`` leaves out the
    last SOA and hangs up.
    """

    def __init__(self, port, answer, cut=False):
        self.asked = []
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                size = int.from_bytes(self.request.recv(2), "big")
                query = dns.message.from_wire(self.request.recv(size))
                zone = query.question[0].name.to_text()
                outer.asked.append((zone.rstrip("."), dns.rdatatype.to_text(query.question[0].rdtype)))
                records, reply = answer(zone.rstrip(".")), dns.message.make_response(query)
                if records is None:
                    return
                if isinstance(records, int):
                    reply.set_rcode(records)
                else:
                    soa = (zone, 300, "IN", "SOA", "ns.example.com. admin.example.com. 1 2 3 4 5")
                    reply.answer = [dns.rrset.from_text(*r) for r in (
                        soa, *((name + ".", 300, "IN", kind, value) for name, kind, value in records),
                        *(() if cut else (soa,)))]
                wire = reply.to_wire()
                self.request.sendall(len(wire).to_bytes(2, "big") + wire)

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = daemon_threads = True

        super().__init__(Server(("127.0.0.1", port), Handler))


class Web(Service):
    """JSON answers chosen by a function of the query string: a list, or an HTTP status to fail with."""

    def __init__(self, answer):
        self.asked = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                outer.asked.append(query)
                body = answer(query)
                self.send_response(body if isinstance(body, int) else 200)
                self.end_headers()
                self.wfile.write(json.dumps(body).encode())

            def log_message(self, *_):
                pass

        super().__init__(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
        self.url = f"http://127.0.0.1:{self.port}/"


class Site(Service):
    """A web service, with TLS when it gets a certificate.

    ``pages`` is {path: (status, [(header, value)], body)}, or a function that gets the handler and answers by itself.
    ``asked`` has the Host and the path of every request.
    """

    def __init__(self, pages, address="127.0.0.1", port=0, pem=None):
        self.asked = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                outer.asked.append((self.headers["Host"], self.path))
                if callable(pages):
                    pages(self)
                    return
                status, headers, body = pages.get(self.path, (404, [], b"not here"))
                self.send_response_only(status)
                for name, value in headers:
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer((address, port), Handler)
        server.handle_error = lambda *_: None  # a visitor that hangs up is part of the tests
        if pem:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(pem)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        super().__init__(server)


def certificate(folder, names, issued_by_ca=True):
    """PEM file with a certificate for ``names``. Returns its path."""
    path, ca = folder / (names[0].replace("*", "_") + ".pem"), folder / "ca.pem"
    if issued_by_ca and not ca.exists():
        _openssl("-subj", "/CN=Loopback test CA", "-keyout", ca, "-out", folder / "ca.crt")
        ca.write_text(ca.read_text() + (folder / "ca.crt").read_text())
    signer = ("-CA", ca, "-CAkey", ca) if issued_by_ca else ()
    _openssl("-subj", "/CN=" + names[0], "-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names),
             "-keyout", folder / "leaf.key", "-out", folder / "leaf.crt", *signer)
    path.write_text((folder / "leaf.key").read_text() + (folder / "leaf.crt").read_text())
    return path


def _openssl(*args):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-days", "30", *map(str, args)], check=True, capture_output=True)


class TLS(Service):
    """TLS server that counts the connections it receives. Without a certificate it only accepts TCP."""

    def __init__(self, address, port=0, pem=None):
        self.connections = 0
        outer, context = self, pem and ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if pem:
            context.load_cert_chain(pem)

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                outer.connections += 1
                if not context:
                    return
                self.request.settimeout(5)
                try:
                    with context.wrap_socket(self.request, server_side=True) as tls:
                        tls.recv(1)
                except OSError:
                    pass

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = daemon_threads = True
            address_family = socket.AF_INET

        super().__init__(Server((address, port), Handler))
