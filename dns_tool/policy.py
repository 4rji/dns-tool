"""Evaluate each inventory row independently under each YAML policy."""
from datetime import timedelta
import yaml

from . import PROFILES
from .correlate import wildcard
from .store import instant

PASS, FAIL, UNKNOWN = "COMPLIANT", "NON-COMPLIANT", "UNKNOWN"


def load_policy(path):
    policy = yaml.safe_load(path.read_text(encoding="utf-8"))
    def check(ok):
        if not ok:
            raise ValueError(f"Invalid or incomplete policy: {path.name}")

    def strings(values):
        return isinstance(values, list) and values and all(isinstance(s, str) and s for s in values)

    check(isinstance(policy, dict) and isinstance(policy.get("revision"), str))
    check(type(policy.get("expiry_warning_days")) is int and policy["expiry_warning_days"] >= 0)
    check(strings(policy.get("deprecated_versions")))
    check(isinstance(policy.get("profiles"), dict) and set(policy["profiles"]) == set(PROFILES))
    for p in policy["profiles"].values():
        check(isinstance(p, dict) and strings(p.get("certificate_signatures")))
        for k in ("keys", "versions"):
            check(isinstance(p.get(k), dict) and p[k])
        for k in ("key_action", "tls_action", "signature_action"):
            check(isinstance(p.get(k), str) and p[k])
        for key, rule in p["keys"].items():
            check(isinstance(rule, dict) and isinstance(rule.get("bits"), list) and rule["bits"])
            check(all(type(x) is int and x > 0 for x in rule["bits"]))
            if key == "ECDSA" or "curves" in rule:
                check(strings(rule.get("curves")))
        for version, rule in p["versions"].items():
            check(isinstance(rule, dict) and strings(rule.get("signatures")))
            check(isinstance(rule.get("suites"), dict) and rule["suites"])
            for suite in rule["suites"].values():
                check(isinstance(suite, dict) and strings(suite.get("exchanges")))
                check("key" not in suite or suite["key"] in p["keys"])
    return policy


def assess(row, profile, policy, now):
    p = policy["profiles"][profile]
    cert = row["certificate"]
    failures, missing, warnings, actions = [], [], [], []

    def reject(reason, action):
        failures.append(reason)
        actions.append(action)

    if not row["owner_in_export"]:
        missing.append("DNS owner export")
    if row["fqdn"].startswith("*."):
        missing.append("concrete hostname for wildcard owner")
    if row["layer"] == "unknown":
        missing.append("deployment layer")
    if row["proxied"] and row["layer"] == "direct":
        missing.append("reconciliation of direct termination with the CDN proxy record")
    if not row["configurations"]:
        missing.append("enabled TLS configuration")
    algorithm = cert.get("key_algorithm")
    size = cert.get("key_size")
    curve = cert.get("curve")
    if not cert:
        missing.append("certificate bound to this hostname and layer")
    else:
        for key in ("issuer", "key_algorithm", "key_size", "certificate_signature",
                    "not_before", "expiration_date", "dns_names"):
            if not cert.get(key):
                missing.append(key.replace("_", " "))
        sans = cert.get("dns_names", [])
        if sans and not {row["fqdn"], wildcard(row["fqdn"])}.intersection(sans):
            reject("Certificate SAN mismatch", "Deploy a certificate covering this exact DNS name.")
        if algorithm == "RSA" and size == 2048:
            reject("RSA-2048 certificate", p["key_action"])
        elif algorithm == "ECDSA" and curve == "P-256":
            reject("ECDSA P-256 certificate", p["key_action"])
        if algorithm == "ECDSA" and not curve:
            missing.append("named EC curve")
        key_rule = p["keys"].get(algorithm)
        if algorithm and (not key_rule or (size and size not in key_rule["bits"]) or
                          (curve and "curves" in key_rule and curve not in key_rule["curves"])):
            if not (algorithm == "RSA" and size == 2048 or algorithm == "ECDSA" and curve == "P-256"):
                reject("Non-approved certificate key: " + " ".join(
                    str(v) for v in (algorithm, curve, size) if v), p["key_action"])
        signature = cert["certificate_signature"]
        if signature and signature not in p["certificate_signatures"]:
            reject("Non-approved certificate signature: " + signature, p["signature_action"])
        if cert["not_before"] and instant(cert["not_before"]) > now:
            reject("Certificate not yet valid", "Verify the validity window and the active certificate.")
        if cert["expiration_date"]:
            left = instant(cert["expiration_date"]) - now
            if left <= timedelta(0):
                reject("Expired certificate", "Replace the expired certificate and confirm deployment.")
            elif left <= timedelta(days=policy["expiry_warning_days"]):
                warnings.append("Certificate expires soon")
                actions.append("Confirm renewal before " + cert["expiration_date"] + ".")

    for config in row["configurations"]:
        if not config["complete"]:
            missing.append("complete enabled settings")
        version = config["tls_version"]
        if not version:
            missing.append("TLS version")
        elif version in policy["deprecated_versions"]:
            reject("Deprecated TLS version: " + version, p["tls_action"])
        elif version not in p["versions"]:
            reject("Non-approved TLS version: " + version, p["tls_action"])

        # For a missing or disallowed version, still check known disallowed algorithms.
        rules = [p["versions"][version]] if version in p["versions"] else list(p["versions"].values())
        suites = {name: spec for rule in rules for name, spec in rule["suites"].items()}
        signatures = {s for rule in rules for s in rule["signatures"]}
        for key in ("cipher_suites", "key_exchange", "signature_algorithms"):
            if not config[key]:
                missing.append(key.replace("_", " "))
        allowed = []
        for suite in config["cipher_suites"]:
            if suite not in suites:
                reject("Non-approved cipher suite: " + suite, p["tls_action"])
                continue
            spec = suites[suite]
            allowed.append(spec)
            if spec.get("key") and algorithm and spec["key"] != algorithm:
                reject("Cipher suite and certificate key disagree: " + suite, p["tls_action"])
            if config["key_exchange"] and not set(spec["exchanges"]).intersection(config["key_exchange"]):
                reject("No approved key exchange for " + suite, p["tls_action"])

        exchanges = {e for spec in (allowed or suites.values()) for e in spec["exchanges"]}
        for exchange in config["key_exchange"]:
            if exchange not in exchanges:
                reject("Non-approved key exchange: " + exchange, p["tls_action"])
            if exchange.startswith("RSA-") and size and exchange != f"RSA-{size}":
                reject("RSA transport and certificate size disagree", p["tls_action"])
        for sig in config["signature_algorithms"]:
            if sig not in signatures:
                reject("Non-approved TLS signature: " + sig, p["signature_action"])
        if algorithm and config["signature_algorithms"] and not any(
            sig == algorithm or sig.startswith(algorithm + "_") for sig in config["signature_algorithms"]
        ):
            reject("No TLS signature matches the certificate key", p["signature_action"])

    if missing:
        actions.append("Supply evidence for " + ", ".join(dict.fromkeys(missing)) + ".")
    return {
        "status": FAIL if failures else UNKNOWN if missing else PASS,
        "findings": list(dict.fromkeys(failures)), "missing": list(dict.fromkeys(missing)),
        "warnings": warnings, "recommendations": list(dict.fromkeys(actions)) or [
            "Retain the evidence and reassess after configuration or certificate changes."],
    }
