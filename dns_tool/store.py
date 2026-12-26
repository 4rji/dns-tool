"""One SQLite snapshot per run. Keep raw DNS content and unrelated names out."""
import json
import re
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE names(fqdn TEXT PRIMARY KEY, zone TEXT NOT NULL);
CREATE TABLE dns(fqdn TEXT REFERENCES names, rrtype TEXT, proxied INTEGER, source TEXT,
                 PRIMARY KEY (fqdn,rrtype,source));
CREATE TABLE certificates(cert_id TEXT PRIMARY KEY, issuer TEXT, key_algorithm TEXT,
    key_size INTEGER, curve TEXT, certificate_signature TEXT, not_before TEXT,
    expiration_date TEXT, source TEXT);
CREATE TABLE sans(cert_id TEXT REFERENCES certificates, pattern TEXT,
                  PRIMARY KEY(cert_id,pattern));
CREATE TABLE bindings(fqdn TEXT REFERENCES names, layer TEXT, port INTEGER NOT NULL DEFAULT 443,
    cert_id TEXT REFERENCES certificates, provider TEXT, source TEXT,
    PRIMARY KEY(fqdn,layer,port,cert_id));
CREATE TABLE tls(fqdn TEXT REFERENCES names, layer TEXT, port INTEGER NOT NULL DEFAULT 443,
    cert_id TEXT, provider TEXT, tls_version TEXT, cipher_suites TEXT, key_exchange TEXT,
    signature_algorithms TEXT, complete INTEGER, source TEXT);
CREATE INDEX tls_endpoint ON tls(fqdn,layer,port);
CREATE TABLE results(fqdn TEXT REFERENCES names, layer TEXT, port INTEGER, cert_id TEXT,
    cnsa_1_0 TEXT, cnsa_2_0 TEXT, report_json TEXT);
CREATE TABLE metadata(key TEXT PRIMARY KEY, value_json TEXT);
"""


def database():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def instant(value):
    value = str(value).strip()
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        if len(value) != 10:
            raise ValueError("Use a date or timestamp with UTC offset")
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def timestamp(value):
    return instant(value).isoformat().replace("+00:00", "Z")


def clean(value):
    if value is None:
        return ""
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        raise ValueError("Expected a string or integer")
    text = str(value).strip()
    return "" if text.upper() in {"UNKNOWN", "N/A", "NULL", "-", "—", "?"} else text


def items(value):
    parts = value if isinstance(value, list) else re.split(r"[;,|]", clean(value))
    return list(dict.fromkeys(clean(p) for p in parts if clean(p)))


def boolean(value):
    if isinstance(value, bool):
        return value
    token = clean(value).lower()
    if token in {"true", "1", "yes"}:
        return True
    if token in {"false", "0", "no", ""}:
        return False
    raise ValueError("Invalid Boolean value")


def normal_name(value):
    name = clean(value).lower().removesuffix(".").encode("idna").decode("ascii")
    labels = name.split(".")
    if labels[0] == "*":
        labels = labels[1:]
    if not labels or len(name) > 253 or any(
        not re.fullmatch(r"[a-z0-9_-]{1,63}", label) for label in labels
    ):
        raise ValueError("Invalid DNS owner name")
    return name


def endpoint_layer(value):
    label = clean(value).lower() or "unknown"
    label = {"cdn": "edge", "cloudflare": "edge"}.get(label, label)
    if label not in {"edge", "origin", "direct", "unknown"}:
        raise ValueError("Layer must be edge, origin, direct or unknown")
    return label


def port_number(value):
    """TCP port of the TLS endpoint. Inventories without a port column mean 443."""
    text = clean(value)
    if not text:
        return 443
    if not text.isdigit() or not 1 <= int(text) <= 65535:
        raise ValueError("Port must be an integer between 1 and 65535")
    return int(text)


def tls_version(value):
    version = re.sub(r"[\s_-]", "", clean(value).upper())
    version = version.replace("TLSV", "TLS").replace("SSLV", "SSL")
    if re.fullmatch(r"1\.[0-3]", version):
        version = "TLS" + version
    return {"TLS1": "TLS1.0", "SSL2": "SSL2.0", "SSL3": "SSL3.0"}.get(version, version)


def token(value):
    value = clean(value).upper()
    flat = re.sub(r"[-_\s]", "", value)
    return {
        "MLDSA87": "ML-DSA-87", "MLKEM1024": "ML-KEM-1024",
        "P384": "P-384", "SECP384R1": "P-384", "NISTP384": "P-384",
        "ECDHEP384": "P-384", "ECDHESECP384R1": "P-384",
        "P256": "P-256", "SECP256R1": "P-256", "PRIME256V1": "P-256",
        "ECDHEP256": "P-256", "EC": "ECDSA",
        "ECDSAWITHSHA384": "ECDSA-SHA384", "SHA384WITHRSAENCRYPTION": "RSA-SHA384",
    }.get(flat, value)


class Importer:
    def __init__(self, db, zones):
        self.db = db
        self.zones = tuple(zones)
        self.excluded = 0
        self.zone_files = []
        self.notes = []
        # Every zone root is reported, even without evidence.
        db.executemany("INSERT INTO names VALUES (?,?)", [(z, z) for z in self.zones])

    def zone_of(self, name):
        """The most specific domain in scope that contains this name."""
        return max((z for z in self.zones if name == z or name.endswith("." + z)),
                   key=len, default=None)

    def name(self, raw):
        name = normal_name(raw)
        zone = self.zone_of(name)
        if not zone:
            self.excluded += 1
            return None
        self.db.execute("INSERT OR IGNORE INTO names VALUES (?,?)", (name, zone))
        return name

    def dns(self, row, source):
        raw = clean(row.get("fqdn") or row.get("name") or row.get("Name"))
        if raw.startswith(r"\052."):
            raw = "*" + raw[4:]
        name = self.name(raw)
        if not name:
            return
        typ = clean(row.get("type") or row.get("Type")).upper() or "OWNER"
        if not re.fullmatch(r"[A-Z0-9_-]+", typ):
            raise ValueError("Invalid record type")
        self.db.execute(
            "INSERT OR IGNORE INTO dns VALUES (?,?,?,?)",
            (name, typ, boolean(row.get("proxied")), source),
        )

    def certificate(self, row, source):
        name = self.name(row["fqdn"]) if clean(row.get("fqdn")) else None
        if not name and clean(row.get("fqdn")):
            return
        sans = [n for n in map(normal_name, items(row.get("dns_names"))) if self.zone_of(n)]
        if not name and not sans:
            if items(row.get("dns_names")):
                self.excluded += 1
                return
            raise ValueError("A certificate needs an FQDN or DNS SANs")
        cert_id = clean(row.get("cert_id")) or source
        algorithm = token(row.get("key_algorithm"))
        curve = token(row.get("curve"))
        size = int(clean(row.get("key_size")) or 0) or None
        # Only parse parameters the inventory explicitly supplies. Never derive
        # a leaf key from an issuer name, a signature or the TLS cipher.
        combined = re.fullmatch(r"(RSA|ECDSA)[ -]+(?:P-?)?(\d+)", algorithm)
        if combined:
            algorithm, bits = combined.groups()
            if size and size != int(bits):
                raise ValueError("Conflicting key sizes")
            size = int(bits)
            if algorithm == "ECDSA" and "P" in row["key_algorithm"].upper():
                if curve and curve != f"P-{bits}":
                    raise ValueError("Conflicting curve parameters")
                curve = f"P-{bits}"
        if size and not 1 <= size <= 2**31-1:
            raise ValueError("Key size must be a positive 32-bit integer")
        start, end = (timestamp(row[k]) if clean(row.get(k)) else ""
                      for k in ("not_before", "expiration_date"))
        if start and end and instant(start) >= instant(end):
            raise ValueError("Certificate validity interval is reversed or empty")
        values = (cert_id, clean(row.get("issuer")), algorithm, size, curve,
                  token(row.get("certificate_signature")), start, end)
        old = self.db.execute("SELECT * FROM certificates WHERE cert_id=?", (cert_id,)).fetchone()
        if old is not None and tuple(old)[:-1] != values:
            raise ValueError("Conflicting inventory records for the same certificate ID")
        self.db.execute("INSERT OR IGNORE INTO certificates VALUES (?,?,?,?,?,?,?,?,?)",
                        (*values, source))
        for san in sans:
            self.db.execute("INSERT OR IGNORE INTO sans VALUES (?,?)", (cert_id, san))
            self.name(san)
        if name:
            self.db.execute("INSERT OR IGNORE INTO bindings VALUES (?,?,?,?,?,?)",
                            (name, endpoint_layer(row.get("layer")), port_number(row.get("port")),
                             cert_id, clean(row.get("provider")), source))

    def tls(self, row, source):
        name = self.name(row.get("fqdn"))
        if not name:
            return
        version = tls_version(row.get("tls_version"))
        if any(ch in version for ch in ";,|"):
            raise ValueError("Use one TLS version per row")
        lists = []
        complete = boolean(row.get("complete"))
        for field in ("cipher_suites", "key_exchange", "signature_algorithms"):
            raw = row.get(field)
            parts = raw if isinstance(raw, list) else re.split(r"[;,|]", clean(raw))
            if any(not clean(v) for v in parts):
                complete = False
            lists.append(json.dumps([token(v) for v in items(raw)]))
        self.db.execute("INSERT INTO tls VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (name, endpoint_layer(row.get("layer")), port_number(row.get("port")),
                         clean(row.get("cert_id")),
                         clean(row.get("provider")), version, *lists, complete, source))
