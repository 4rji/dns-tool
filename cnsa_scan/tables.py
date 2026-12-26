"""IANA code points and the token names the dns_tool policy expects."""
import re
import shutil
import subprocess

# Named groups (RFC 8422, RFC 7919, draft-ietf-tls-ecdhe-mlkem, draft-ietf-tls-mlkem).
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
}
GROUP_IDS = {name: code for code, name in GROUPS.items()}
# Groups a server can realistically negotiate in TLS 1.2 (curves only).
TLS12_CURVES = ("secp256r1", "secp384r1", "secp521r1", "x25519", "x448")

# Signature schemes (RFC 8446 §4.2.3, draft-ietf-tls-mldsa). Key = IANA name, value = code.
SIGNATURE_SCHEMES = {
    "rsa_pkcs1_sha1": 0x0201, "ecdsa_sha1": 0x0203,
    "rsa_pkcs1_sha256": 0x0401, "rsa_pkcs1_sha384": 0x0501, "rsa_pkcs1_sha512": 0x0601,
    "ecdsa_secp256r1_sha256": 0x0403, "ecdsa_secp384r1_sha384": 0x0503,
    "ecdsa_secp521r1_sha512": 0x0603,
    "rsa_pss_rsae_sha256": 0x0804, "rsa_pss_rsae_sha384": 0x0805, "rsa_pss_rsae_sha512": 0x0806,
    "ed25519": 0x0807, "ed448": 0x0808,
    "rsa_pss_pss_sha256": 0x0809, "rsa_pss_pss_sha384": 0x080A, "rsa_pss_pss_sha512": 0x080B,
    "mldsa44": 0x0904, "mldsa65": 0x0905, "mldsa87": 0x0906,
}
SCHEME_NAMES = {code: name for name, code in SIGNATURE_SCHEMES.items()}
TLS13_SCHEMES = [n for n in SIGNATURE_SCHEMES if not n.startswith("rsa_pkcs1") and "sha1" not in n]
TLS12_SCHEMES = [n for n in SIGNATURE_SCHEMES if not n.startswith("mldsa")]

VERSIONS = {"SSL3.0": 0x0300, "TLS1.0": 0x0301, "TLS1.1": 0x0302, "TLS1.2": 0x0303, "TLS1.3": 0x0304}
VERSION_NAMES = {code: name for name, code in VERSIONS.items()}

# Fallback suite universe when OpenSSL cannot list them. Codes are IANA.
FALLBACK_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
    0x1305: "TLS_AES_128_CCM_8_SHA256",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0005: "TLS_RSA_WITH_RC4_128_SHA",
}


def openssl_binary():
    """Prefer an OpenSSL with ML-KEM support (3.5+)."""
    for candidate in ("openssl", "/opt/homebrew/opt/openssl@3/bin/openssl",
                      "/usr/local/opt/openssl@3/bin/openssl"):
        path = shutil.which(candidate) if "/" not in candidate else candidate
        if path and _supports_mlkem(path):
            return path, True
    path = shutil.which("openssl")
    return path, False


def _supports_mlkem(binary):
    try:
        out = subprocess.run([binary, "list", "-kem-algorithms"], capture_output=True,
                             text=True, timeout=15).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return "MLKEM1024" in out or "ML-KEM-1024" in out


def suite_table(binary):
    """{code: (iana_name, min_version_name)} from ``openssl ciphers -V -stdname``."""
    table = {}
    if binary:
        try:
            out = subprocess.run([binary, "ciphers", "-V", "-stdname", "ALL:COMPLEMENTOFALL"],
                                 capture_output=True, text=True, timeout=15).stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        for line in out.splitlines():
            m = re.match(r"\s*0x([0-9A-F]{2}),0x([0-9A-F]{2}) - (\S+)\s+- \S+\s+(\S+)", line)
            if m:
                code = int(m.group(1) + m.group(2), 16)
                version = m.group(4).replace("TLSv", "TLS").replace("SSLv", "SSL")
                table[code] = (m.group(3), version)
    for code, name in FALLBACK_SUITES.items():
        table.setdefault(code, (name, "TLS1.3" if code >> 8 == 0x13 else "TLS1.2"))
    return table


def exchange_token(group):
    """Named group -> token the policy compares (store.token normalises P-384 etc.)."""
    return {
        "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
        "x25519": "X25519", "x448": "X448",
        "ffdhe2048": "FFDHE2048", "ffdhe3072": "FFDHE3072", "ffdhe4096": "FFDHE4096",
        "ffdhe6144": "FFDHE6144", "ffdhe8192": "FFDHE8192",
        "MLKEM512": "ML-KEM-512", "MLKEM768": "ML-KEM-768", "MLKEM1024": "ML-KEM-1024",
    }.get(group, group.upper())


def scheme_token(scheme):
    return scheme.upper().replace("MLDSA", "ML-DSA-")
