"""Full handshakes through ``openssl s_client`` (3.5+ for ML-KEM / ML-DSA)."""
import hashlib
import re
import subprocess
from datetime import datetime, timezone

KEY_OIDS = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
            "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
MLDSA_BITS = {"ML-DSA-44": 1312 * 8, "ML-DSA-65": 1952 * 8, "ML-DSA-87": 2592 * 8}
STARTTLS_FLAG = {25: "smtp", 587: "smtp", 110: "pop3", 143: "imap", 389: "ldap"}


class HandshakeError(Exception):
    pass


def _run(args, timeout, stdin=b""):
    try:
        done = subprocess.run(args, input=stdin, capture_output=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        raise HandshakeError(str(exc)) from exc
    return done.returncode, done.stdout.decode("utf-8", "replace") + done.stderr.decode("utf-8", "replace")


# Offer every group the policy can name so a strict server (P-384 only, ML-KEM only)
# still completes. Falls back to the OpenSSL default list when a name is unknown.
GROUPS_PQ = ("X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:MLKEM768:secp384r1:X25519:"
             "secp256r1:secp521r1:X448:ffdhe3072:ffdhe4096:ffdhe2048")
GROUPS_CLASSIC = "secp384r1:X25519:secp256r1:secp521r1:X448:ffdhe3072:ffdhe4096:ffdhe2048"


def s_client(binary, host, port, sni, extra=(), timeout=20.0, pq=True):
    """One handshake. Returns the parsed session or raises HandshakeError."""
    args = [binary, "s_client", "-connect", f"{host}:{port}", "-showcerts", "-no_ign_eof",
            "-cipher", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"]
    args += ["-servername", sni] if sni else ["-noservername"]
    if port in STARTTLS_FLAG:
        args += ["-starttls", STARTTLS_FLAG[port]]
    args += list(extra)
    groups = GROUPS_PQ if pq else GROUPS_CLASSIC
    code, out = _run(args + ["-groups", groups], timeout)
    if "New, " not in out and ("groups" in out or "Error with command" in out):
        code, out = _run(args, timeout)
    match = re.search(r"New, (TLSv1\.[0-3]|SSLv3), Cipher is (\S+)", out)
    if not match or match.group(2) == "(NONE)":
        reason = re.search(r"alert (\w+)|:error:[^\n]*", out)
        raise HandshakeError(reason.group(0) if reason else f"no session (exit {code})")
    session = {
        "version": match.group(1).replace("TLSv", "TLS").replace("SSLv", "SSL"),
        "cipher": match.group(2),
        "temp_key": _group(re.search(r"Server Temp Key: ([^\n]+)", out)),
        "group": (re.search(r"Negotiated TLS1\.3 group: (\S+)", out) or [None, None])[1],
        "peer_signature": (re.search(r"Peer signature type: (\S+)", out) or [None, None])[1],
        "peer_digest": (re.search(r"Peer signing digest: (\S+)", out) or [None, None])[1],
        "chain": re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", out, re.S),
    }
    if not session["chain"]:
        raise HandshakeError("handshake without certificate")
    return session


def _group(match):
    if not match:
        return None
    text = match.group(1)
    if text.startswith("ECDH, "):
        return text.split(", ")[1]
    return text.split(",")[0].strip()


def certificate(binary, pem, timeout=15.0):
    """Leaf fields in the vocabulary of dns_tool. Key type is read from the SPKI OID name."""
    code, out = _run([binary, "x509", "-noout", "-text", "-fingerprint", "-sha256",
                      "-nameopt", "RFC2253"], timeout, pem.encode())
    if code != 0:
        raise HandshakeError("x509 parse failed")
    fp = re.search(r"Fingerprint=([0-9A-F:]+)", out, re.I)
    cert = {
        "cert_id": fp.group(1).replace(":", "").lower() if fp else hashlib.sha256(pem.encode()).hexdigest(),
        "issuer": _line(out, "Issuer: "),
        "subject": _line(out, "Subject: "),
        "not_before": _date(_line(out, "Not Before: ")),
        "expiration_date": _date(_line(out, "Not After : ")),
        "dns_names": [], "key_algorithm": "", "key_size": None, "curve": "",
        "certificate_signature": "",
    }
    san = re.search(r"Subject Alternative Name:\s*\n\s*([^\n]+)", out)
    if san:
        cert["dns_names"] = [p.strip()[4:].lower() for p in san.group(1).split(",")
                             if p.strip().startswith("DNS:")]
    pka = _line(out, "Public Key Algorithm: ")
    bits = re.search(r"Public-Key: \((\d+) bit", out)
    algorithm = KEY_OIDS.get(pka, pka)
    if algorithm in ("id-ecPublicKey", "EC"):
        cert["key_algorithm"] = "ECDSA"
        curve = re.search(r"(?:NIST CURVE|ASN1 OID): (\S+)", out)
        cert["curve"] = _curve(curve.group(1)) if curve else ""
    elif algorithm in ("rsaEncryption", "rsassaPss", "RSA", "RSA-PSS"):
        cert["key_algorithm"] = "RSA"
    elif algorithm.startswith("ML-DSA"):
        cert["key_algorithm"] = algorithm
        cert["key_size"] = MLDSA_BITS.get(algorithm)
    else:
        cert["key_algorithm"] = algorithm
    if bits and not cert["key_size"]:
        cert["key_size"] = int(bits.group(1))
    cert["certificate_signature"] = _signature(out)
    return cert


def _line(text, prefix):
    m = re.search(r"^\s*" + re.escape(prefix) + r"(.*)$", text, re.M)
    return m.group(1).strip() if m else ""


def _date(text):
    for fmt in ("%b %d %H:%M:%S %Y GMT", "%b %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
        except ValueError:
            continue
    return ""


def _curve(name):
    return {"secp384r1": "P-384", "P-384": "P-384", "prime256v1": "P-256", "secp256r1": "P-256",
            "P-256": "P-256", "secp521r1": "P-521", "P-521": "P-521"}.get(name, name)


def _signature(text):
    sig = _line(text, "Signature Algorithm: ")
    low = sig.lower()
    m = re.fullmatch(r"(ecdsa|dsa)-with-(sha\d+)", low)
    if m:
        return f"{m.group(1).upper()}-{m.group(2).upper()}"
    m = re.fullmatch(r"(sha\d+)withrsaencryption", low)
    if m:
        return f"RSA-{m.group(1).upper()}"
    if low == "rsassapss":
        h = re.search(r"Hash Algorithm: (sha\d+)", text)
        return "RSA-PSS-" + (h.group(1).upper() if h else "UNKNOWN")
    return KEY_OIDS.get(sig, sig.upper())
