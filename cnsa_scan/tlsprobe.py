"""Raw ClientHello probes. Only the clear-text part of the handshake is read.

Nothing here derives keys. A probe sends one hand-built ClientHello and reports
what the server answered: ServerHello (version, suite), HelloRetryRequest
(selected group), ServerKeyExchange (curve, DH prime, signature scheme) or an alert.
"""
import os
import socket
import struct

from .tables import GROUP_IDS, SIGNATURE_SCHEMES, VERSIONS

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
# Shared leading bytes of every RFC 7919 prime (2^b - 2^(b-64) + ... ).
FFDHE_PREFIX = bytes.fromhex("FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1")
ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
          42: "bad_certificate", 47: "illegal_parameter", 49: "access_denied", 50: "decode_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name"}


class ProbeError(Exception):
    """Network or protocol failure: the question stays unanswered (not a 'no')."""


def _ext(kind, body):
    return struct.pack(">HH", kind, len(body)) + body


def _vector16(items):
    body = b"".join(struct.pack(">H", i) for i in items)
    return struct.pack(">H", len(body)) + body


def client_hello(version, suites, groups, schemes, sni, key_share=True):
    """Build one ClientHello record for ``version`` (name from tables.VERSIONS)."""
    code = VERSIONS[version]
    tls13 = version == "TLS1.3"
    legacy = 0x0303 if tls13 else code
    session = os.urandom(32) if tls13 else b""
    body = struct.pack(">H", legacy) + os.urandom(32) + bytes([len(session)]) + session
    body += _vector16(suites) + b"\x01\x00"
    exts = []
    if sni and version != "SSL3.0":
        host = sni.encode("idna")
        exts.append(_ext(0, struct.pack(">HBH", len(host) + 3, 0, len(host)) + host))
    if version != "SSL3.0":
        exts.append(_ext(10, _vector16(GROUP_IDS[g] for g in groups)))
        exts.append(_ext(11, b"\x01\x00"))
        exts.append(_ext(0xFF01, b"\x00"))
    if code >= 0x0303:
        exts.append(_ext(13, _vector16(SIGNATURE_SCHEMES[s] for s in schemes)))
    if tls13:
        exts.append(_ext(43, b"\x02\x03\x04"))
        exts.append(_ext(45, b"\x01\x01"))
        shares = b""
        if key_share:
            # Any 32 bytes are a valid X25519 u-coordinate; we never finish the exchange.
            shares = struct.pack(">HH", GROUP_IDS["x25519"], 32) + os.urandom(32)
        exts.append(_ext(51, struct.pack(">H", len(shares)) + shares))
    if exts:
        ext_block = b"".join(exts)
        body += struct.pack(">H", len(ext_block)) + ext_block
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record_version = 0x0300 if version == "SSL3.0" else 0x0301
    return b"\x16" + struct.pack(">HH", record_version, len(handshake)) + handshake


def starttls(sock, protocol, timeout):
    """Drive the plaintext prelude until the server is ready for a TLS handshake."""
    sock.settimeout(timeout)
    stream = sock.makefile("rb")

    def expect(prefix):
        while True:
            line = stream.readline()
            if not line:
                raise ProbeError(f"{protocol}: connection closed before {prefix!r}")
            text = line.decode("latin-1").rstrip("\r\n")
            if text.startswith(prefix):
                return text
            if protocol == "smtp" and text[:3].isdigit() and text[3:4] == " " and not text.startswith(prefix):
                raise ProbeError(f"smtp: unexpected reply {text[:40]!r}")

    if protocol == "smtp":
        expect("220")
        sock.sendall(b"EHLO scanner.invalid\r\n")
        expect("250 ")
        sock.sendall(b"STARTTLS\r\n")
        expect("220")
    elif protocol == "imap":
        expect("* OK")
        sock.sendall(b"a1 STARTTLS\r\n")
        expect("a1 OK")
    elif protocol == "pop3":
        expect("+OK")
        sock.sendall(b"STLS\r\n")
        expect("+OK")
    else:
        raise ProbeError(f"STARTTLS protocol {protocol} not supported by the raw probe")


class RecordReader:
    def __init__(self, sock):
        self.sock = sock
        self.buffer = b""

    def _fill(self, size):
        while len(self.buffer) < size:
            chunk = self.sock.recv(16384)
            if not chunk:
                raise ProbeError("connection closed")
            self.buffer += chunk

    def record(self):
        self._fill(5)
        kind, _, length = struct.unpack(">BHH", self.buffer[:5])
        self._fill(5 + length)
        payload = self.buffer[5:5 + length]
        self.buffer = self.buffer[5 + length:]
        return kind, payload


def _extensions(data):
    found = {}
    pos = 0
    while pos + 4 <= len(data):
        kind, length = struct.unpack(">HH", data[pos:pos + 4])
        found[kind] = data[pos + 4:pos + 4 + length]
        pos += 4 + length
    return found


def parse_server_hello(body):
    version, = struct.unpack(">H", body[:2])
    random = body[2:34]
    sid_len = body[34]
    pos = 35 + sid_len
    suite, = struct.unpack(">H", body[pos:pos + 2])
    pos += 3
    result = {"kind": "server_hello", "version": version, "suite": suite, "selected_group": None}
    if pos + 2 <= len(body):
        ext_len, = struct.unpack(">H", body[pos:pos + 2])
        exts = _extensions(body[pos + 2:pos + 2 + ext_len])
        if 43 in exts and len(exts[43]) == 2:
            result["version"], = struct.unpack(">H", exts[43])
        if random == HRR_RANDOM:
            result["kind"] = "hrr"
            if 51 in exts and len(exts[51]) >= 2:
                result["selected_group"], = struct.unpack(">H", exts[51][:2])
        elif 51 in exts and len(exts[51]) >= 2:
            result["selected_group"], = struct.unpack(">H", exts[51][:2])
    return result


def parse_server_key_exchange(body, suite_name, version):
    """Clear-text parameters of a TLS <= 1.2 ServerKeyExchange."""
    info = {"curve": None, "dh_bits": None, "dh_ffdhe": False, "scheme": None}
    pos = 0
    if "ECDH" in suite_name:
        if body[0] != 3:
            return info
        info["curve"], = struct.unpack(">H", body[1:3])
        pos = 3 + 1 + body[3]
    elif "DH" in suite_name:
        p_len, = struct.unpack(">H", body[:2])
        prime = body[2:2 + p_len].lstrip(b"\x00")
        info["dh_bits"] = len(prime) * 8
        info["dh_ffdhe"] = prime.startswith(FFDHE_PREFIX)
        pos = 2 + p_len
        for _ in range(2):
            length, = struct.unpack(">H", body[pos:pos + 2])
            pos += 2 + length
    else:
        return info
    if version == 0x0303 and pos + 2 <= len(body):
        info["scheme"], = struct.unpack(">H", body[pos:pos + 2])
    return info


class Probe:
    def __init__(self, host, port, sni, starttls_protocol=None, timeout=6.0):
        self.host, self.port, self.sni = host, port, sni
        self.starttls = starttls_protocol
        self.timeout = timeout

    def hello(self, version, suites, groups, schemes, suite_names, key_share=True):
        """Send one ClientHello. Returns a dict with kind: server_hello|hrr|alert."""
        if not suites:
            raise ProbeError("no suites to offer")
        try:
            with socket.create_connection((self.host, self.port), timeout=self.timeout) as sock:
                sock.settimeout(self.timeout)
                if self.starttls:
                    starttls(sock, self.starttls, self.timeout)
                sock.sendall(client_hello(version, suites, groups, schemes, self.sni, key_share))
                return self._read(sock, suite_names)
        except (OSError, struct.error, IndexError) as exc:
            raise ProbeError(str(exc) or exc.__class__.__name__) from exc

    def _read(self, sock, suite_names):
        reader = RecordReader(sock)
        handshake = b""
        result = None
        while True:
            try:
                kind, payload = reader.record()
            except ProbeError:
                if result:
                    return result
                raise
            if kind == 21:
                if result:
                    return result
                return {"kind": "alert", "level": payload[0], "description": payload[1],
                        "alert": ALERTS.get(payload[1], str(payload[1]))}
            if kind != 22:
                if result:
                    return result
                raise ProbeError(f"unexpected record type {kind}")
            handshake += payload
            while len(handshake) >= 4:
                msg_type = handshake[0]
                length = int.from_bytes(handshake[1:4], "big")
                if len(handshake) < 4 + length:
                    break
                body = handshake[4:4 + length]
                handshake = handshake[4 + length:]
                if msg_type == 2:
                    result = parse_server_hello(body)
                    if result["kind"] == "hrr" or result["version"] == 0x0304:
                        return result
                elif msg_type == 12 and result:
                    result["ske"] = parse_server_key_exchange(
                        body, suite_names.get(result["suite"], ""), result["version"])
                elif msg_type == 14 and result:
                    return result
            if result and "ske" in result:
                return result


def tcp_open(host, port, timeout=3.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
