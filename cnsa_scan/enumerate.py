"""Enumerate everything a TLS endpoint accepts, per protocol version."""
from .handshake import HandshakeError, STARTTLS_FLAG, certificate, s_client
from .tables import (GROUPS, GROUP_IDS, SCHEME_NAMES, SIGNATURE_SCHEMES, TLS12_CURVES,
                     TLS12_SCHEMES, TLS13_SCHEMES, VERSIONS, VERSION_NAMES, exchange_token,
                     scheme_token)
from .tlsprobe import Probe, ProbeError

ORDER = ("SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3")
RAW_STARTTLS = {25: "smtp", 587: "smtp", 110: "pop3", 143: "imap"}


class Endpoint:
    def __init__(self, host, port, sni, suites, openssl, pq_capable, timeout=6.0, log=None):
        self.host, self.port, self.sni = host, port, sni
        self.suites = suites  # {code: (iana, min_version)}
        self.names = {code: iana for code, (iana, _) in suites.items()}
        self.openssl, self.pq = openssl, pq_capable
        self.timeout = timeout
        self.log = log or (lambda *_: None)
        starttls = RAW_STARTTLS.get(port)
        if port in STARTTLS_FLAG and not starttls:
            starttls = "unsupported"
        self.probe = Probe(host, port, sni, starttls, timeout)
        self.errors = []
        self.session, self.chain = None, []

    # ---------------------------------------------------------------- helpers
    def _candidates(self, version):
        code = VERSIONS[version]
        out = []
        for suite, (_, minimum) in self.suites.items():
            if version == "TLS1.3":
                if minimum == "TLS1.3":
                    out.append(suite)
            elif minimum != "TLS1.3" and VERSIONS.get(minimum, 0x0300) <= code:
                out.append(suite)
        return out

    def _hello(self, version, suites, groups=None, schemes=None, key_share=True):
        if groups is None:
            groups = (list(GROUPS.values()) if version == "TLS1.3"
                      else list(TLS12_CURVES) + ["ffdhe2048", "ffdhe3072", "ffdhe4096"])
        schemes = schemes or (TLS13_SCHEMES if version == "TLS1.3" else TLS12_SCHEMES)
        try:
            return self.probe.hello(version, suites, groups, schemes, self.names, key_share)
        except ProbeError as exc:
            self.errors.append(f"{version}: {exc}")
            return None

    # ----------------------------------------------------------------- suites
    def suites_for(self, version):
        """Server-preference-ordered list of accepted suites, or None if version is off."""
        remaining = self._candidates(version)
        if not remaining:
            return None, True
        accepted, complete = [], True
        # Elimination: offer everything left, remove what the server picks, repeat.
        while remaining:
            reply = self._hello(version, remaining)
            if reply is None:
                complete = False
                break
            if reply["kind"] == "alert":
                break
            if reply["version"] != VERSIONS[version] or reply["suite"] not in remaining:
                break
            accepted.append(reply["suite"])
            remaining.remove(reply["suite"])
        if not accepted and self.errors:
            return None, False
        return accepted, complete

    # ----------------------------------------------------------------- groups
    def groups_tls13(self, suites):
        found, complete = [], True
        for name, code in GROUP_IDS.items():
            reply = self._hello("TLS1.3", suites, groups=[name], key_share=False)
            if reply is None:
                complete = False
                continue
            if reply["kind"] == "hrr" and reply["selected_group"] == code:
                found.append(name)
        return found, complete

    def groups_tls12(self, version, suites):
        found, complete = [], True
        ecdhe = [s for s in suites if "ECDHE" in self.names[s]]
        dhe = [s for s in suites if "_DHE_" in self.names[s]]
        for curve in TLS12_CURVES if ecdhe else ():
            reply = self._hello(version, ecdhe, groups=[curve])
            if reply is None:
                complete = False
                continue
            ske = reply.get("ske") if reply["kind"] == "server_hello" else None
            if ske and ske["curve"] == GROUP_IDS[curve]:
                found.append(curve)
        if dhe:
            reply = self._hello(version, dhe)
            ske = reply.get("ske") if reply and reply["kind"] == "server_hello" else None
            if reply is None:
                complete = False
            elif ske and ske["dh_bits"]:
                found.append(("ffdhe" if ske["dh_ffdhe"] else "DHE-") + str(ske["dh_bits"]))
        return found, complete

    # ------------------------------------------------------------- signatures
    def schemes_tls12(self, version, suites):
        if version != "TLS1.2":
            return [], True
        signing = [s for s in suites if "ECDHE" in self.names[s] or "_DHE_" in self.names[s]]
        if not signing:
            return [], True
        found, complete = [], True
        for scheme in TLS12_SCHEMES:
            reply = self._hello(version, signing, schemes=[scheme])
            if reply is None:
                complete = False
                continue
            ske = reply.get("ske") if reply["kind"] == "server_hello" else None
            if ske and ske["scheme"] == SIGNATURE_SCHEMES[scheme]:
                found.append(scheme)
        return found, complete

    def schemes_tls13(self, key_algorithm, curve):
        """Full handshakes with a single signature_algorithms entry each."""
        if key_algorithm == "ECDSA":
            wanted = [s for s in TLS13_SCHEMES if s.startswith("ecdsa")]
        elif key_algorithm == "RSA":
            wanted = [s for s in TLS13_SCHEMES if s.startswith("rsa_pss")]
        elif key_algorithm.startswith("ML-DSA"):
            wanted = [s for s in TLS13_SCHEMES if s.startswith("mldsa")]
        else:
            wanted = list(TLS13_SCHEMES)
        found, complete = [], True
        for scheme in wanted:
            try:
                s_client(self.openssl, self.host, self.port, self.sni,
                         ["-tls1_3", "-sigalgs", scheme], self.timeout * 3, self.pq)
                found.append(scheme)
            except HandshakeError as exc:
                if "sigalgs" in str(exc):  # this OpenSSL does not know the scheme name
                    complete = False
        return found, complete

    # -------------------------------------------------------------------- run
    def identify(self):
        """One ordinary handshake. Returns the certificate of whoever answers, or None."""
        try:
            self.session = s_client(self.openssl, self.host, self.port, self.sni,
                                    timeout=self.timeout * 3, pq=self.pq)
            self.chain = [certificate(self.openssl, pem) for pem in self.session["chain"]]
        except HandshakeError as exc:
            self.errors.append(f"handshake: {exc}")
        return self.chain[0] if self.chain else None

    def run(self, leaf):
        """Everything the endpoint accepts: (configs, certificate sent without SNI) in dns_tool vocabulary."""
        default = None
        # No handshake and no answer to a plain hello either: it takes connections but does not speak TLS.
        if leaf is None and self._hello("TLS1.2", self._candidates("TLS1.2")) is None:
            return [], None
        if self.sni and self.port not in STARTTLS_FLAG:
            try:
                plain = s_client(self.openssl, self.host, self.port, None,
                                 timeout=self.timeout * 3, pq=self.pq)
                default = certificate(self.openssl, plain["chain"][0])
            except HandshakeError:
                default = None
        configs = []
        for version in ORDER:
            accepted, complete = self.suites_for(version)
            if not accepted:
                continue
            if version == "TLS1.3":
                groups, ok = self.groups_tls13(accepted)
                complete &= ok
                if not self.pq:
                    groups = [g for g in groups if "MLKEM" not in g]
                    complete = False
                schemes, ok = self.schemes_tls13(leaf["key_algorithm"] if leaf else "", leaf and leaf["curve"])
                complete &= ok
            else:
                groups, ok = self.groups_tls12(version, accepted)
                complete &= ok
                schemes, ok = self.schemes_tls12(version, accepted)
                complete &= ok
            exchanges = [exchange_token(g) for g in groups]
            rsa_kx = [s for s in accepted if self.names[s].startswith("TLS_RSA_WITH")]
            if rsa_kx and leaf and leaf["key_algorithm"] == "RSA" and leaf["key_size"]:
                exchanges.append(f"RSA-{leaf['key_size']}")
            configs.append({
                "tls_version": version,
                "cipher_suites": [self.names[s] for s in accepted],
                "key_exchange": exchanges,
                "signature_algorithms": [scheme_token(s) for s in schemes],
                "complete": bool(complete and not self.errors),
            })
        return configs, default
