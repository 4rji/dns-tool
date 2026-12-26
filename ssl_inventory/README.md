# Offline DNS & SSL inventory

This offline tool reuses the Python evaluator, SQLite schema, YAML policy and HTML reports already in this repository. It reads local exports only. It never resolves names, requests certificate transparency data, connects to TLS endpoints or runs the collection package.

**Registration coverage remains unknown without zone exports.** A scope entry, a DNS response code or a certificate name cannot establish that a name is registered. To account for every registered owner, supply complete exports for each zone, delegated child zone and relevant DNS view. Keep public and private views in separate runs when their configurations differ.

## Run from the project root

It needs Python 3.12 or newer, dnspython, PyYAML and Jinja2. All commands below run from the project root.

```sh
.venv/bin/python -m ssl_inventory --sample
.venv/bin/python -m unittest discover -s ssl_inventory/tests -v
```

Install the requirements from your package index or a local wheel directory.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### Try the synthetic example

`--sample` loads the two example zones under `ssl_inventory/samples` at midnight UTC on December 17, 2026. The report in `reports/sample` is marked as synthetic. It exercises BIND, Cloudflare JSON, certificate CSV and TLS JSON imports.

| Example | CNSA 1.0 | CNSA 2.0 | Evidence |
| --- | --- | --- | --- |
| portal.example.test | COMPLIANT | NON-COMPLIANT | Two enabled TLS versions and a classical certificate |
| shop.example.org, edge | NON-COMPLIANT | NON-COMPLIANT | Cloudflare edge with ECDSA P-256 |
| shop.example.org, origin | NON-COMPLIANT | COMPLIANT | Declared ML-DSA-87 and ML-KEM-1024 configuration |
| cdn.example.org, origin | UNKNOWN | UNKNOWN | Edge evidence only |
| partial.example.test | UNKNOWN | NON-COMPLIANT | Missing key exchange, known classical certificate |
| legacy.example.test | NON-COMPLIANT | NON-COMPLIANT | Expired RSA-2048 certificate and TLS 1.0 |
| www.dev.example.test | UNKNOWN | UNKNOWN | Possible wildcard certificate, unconfirmed deployment |

### Import organizational exports

Each file option is repeatable. For a custom assessment the detailed dashboard is `index.html`. Supply a consistent snapshot. The default evaluation time is the current UTC time. Use `--as-of` to reproduce a historical decision.

```sh
.venv/bin/python -m ssl_inventory \
  --domains domains.txt \
  --zone example.com=/path/to/example.com.zone \
  --zone example.net=/path/to/example.net.zone \
  --dns /path/to/other-zone-owners.json \
  --certs /path/to/certificates.csv \
  --tls /path/to/enabled-tls.json \
  --as-of 2027-01-10T12:00:00Z \
  --out reports/internal
```

Use `--bundle DIRECTORY` to import the three JSON files named `dns.json`, `certs.json` and `tls.json` from a scan folder. Combine this with a separate `--policy FILE` or additional exports for a new assessment. With only `--domains FILE`, every scope root is listed as `UNKNOWN`.

## Input contract

Use UTF-8 CSV with headers or a JSON array of objects. List fields accept JSON arrays or values separated by a pipe, comma or semicolon. Quote CSV values that contain commas. Use ISO dates at midnight UTC or timestamps with offsets. Optional `source` labels appear beside file and row references. Supply public certificate metadata only. No private keys are needed.

| Option | Fields and interpretation |
| --- | --- |
| `--domains` | One root per line. A hash starts a comment. The longest matching zone wins. Only the exact root and its descendants qualify. |
| `--zone ORIGIN=FILE` | BIND master file with relative or absolute names. Only the ORIGIN and TTL directives are enabled. Wildcard and service owners are retained as written after normalization. |
| `--dns` | `fqdn` or `name`, `type`, optional `proxied`. Also accepts Cloudflare `result` or Route 53 `ResourceRecordSets`. Consolidate all pages before import. Use an RR type or `OWNER` only for authoritative exports. Prefix observations with `OBSERVED_`. A missing type is observational. |
| `--certs` | `fqdn`, `layer`, `port`, `provider`, `cert_id`, `issuer`, `key_algorithm`, `key_size` in bits, `curve`, `certificate_signature`, `not_before`, `expiration_date`, `dns_names`. Use a stable certificate ID. A blank FQDN with SANs is candidate evidence only. |
| `--tls` | One row per enabled version with `fqdn`, `layer`, `port`, `provider`, `cert_id`, `tls_version`, `cipher_suites`, `key_exchange`, `signature_algorithms`, `complete`. Use IANA cipher suite names. Set `complete` to true only for a complete inventory of enabled settings. An individual handshake is partial evidence. |

The shared schema uses port 443 when omitted. Specify the port for other listeners. The layers are `direct`, `edge`, `origin` and `unknown`. Use `proxied=true` for Cloudflare proxy records. For another CDN supply the edge layer and provider explicitly. A provider or issuer name alone cannot establish the deployment layer.

The join uses FQDN, layer, port and certificate ID. A TLS row missing an ID can inherit a unique binding on that same endpoint. Ambiguous bindings stay separate. A wildcard SAN covers only one additional label. The engine never copies an edge certificate or configuration into an unobserved origin. A placeholder origin row records this gap without asserting that a listener exists.

## Policy and decision rules

The default is `policies/cnsa.yaml`. Its source advisory is `docs/CSA_Immediate_Actions_Push_Toward_PQC.md`, NSA PP-26-4956, sections 1–4 and appendix tables I and II. The shared policy applies strict service allowlists to all reported enabled settings. These are inventory checks. They do not certify software implementations, validate entire trust chains, check revocation or establish a formal CNSA authorization.

- **CNSA 1.0** uses TLS 1.2 or 1.3, the version-specific AES-256-GCM suites, P-384 or 3072/4096-bit RSA keys, SHA-384 signature rules and suite-specific key exchanges. The TLS profile narrows the advisory's general minimum key sizes. See [RFC 9151, sections 4–7](https://www.rfc-editor.org/rfc/rfc9151.html#section-4).
- **CNSA 2.0** uses TLS 1.3, `TLS_AES_256_GCM_SHA384`, standalone ML-KEM-1024 and ML-DSA-87. The pinned [TLS profile draft 07](https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-tls-profile-07) is a work in progress. A hybrid group alone does not pass this policy. For ML-DSA-87, `key_size=20736` represents the raw public key length of 2,592 bytes as defined in [RFC 9881, section 4](https://www.rfc-editor.org/rfc/rfc9881.html#section-4).
- TLS 1.0 and 1.1 are deprecated under [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html). The default policy also flags SSL 2.0 and 3.0. TLS 1.2 is allowed only in the classical profile.
- **NON-COMPLIANT** takes precedence if a documented violation exists, even when other fields are missing. Examples include RSA-2048, ECDSA P-256, expired or future-dated certificates, SAN mismatches and disallowed settings.
- **UNKNOWN** applies when no violation is known but required evidence is absent. Examples include a missing authoritative owner, unconfirmed deployment layer, partial settings, or missing signatures, key parameters, SANs or dates.
- **COMPLIANT** requires all configured checks to pass with complete evidence. Approaching expiration is a warning until the expiration instant. The reports keep warnings, missing evidence and recommendations separate for each profile.

To adjust the policy, copy `policy.yaml` from the generated folder elsewhere, edit the allowlists, remediation text or `expiry_warning_days` and use `--policy` with a custom or sample run. Keep both profile keys.

## Output and reproducibility

Generated reports stay under `reports` by default. Git ignores them. Outputs contain internal hostnames and provider metadata. Keep the files together with restricted access. A repeated run replaces files of the same report mode after staging. Choose a fresh `--out` to preserve older custom runs.

| File | Contents |
| --- | --- |
| `index.html` | Searchable inventory with evidence, per-version settings and remediation |
| `inventory.csv` | All records, flattened TLS fields, two statuses, reasons, warnings, gaps, recommendations and sources |
| `inventory.json` | Full per-version evidence, SAN candidates, assessments, counts, coverage and input SHA-256 digests |
| `inventory.sqlite` | Normalized evidence, per-record JSON in `results` and policy and provenance in `metadata` |
| `domains.txt`, `policy.yaml` | Deduplicated scope and the YAML used by this run |

For a count by deployment layer and decision, query the SQLite snapshot locally.

```sql
SELECT layer, cnsa_1_0, cnsa_2_0, count(*) AS records
FROM results
GROUP BY layer, cnsa_1_0, cnsa_2_0
ORDER BY layer, cnsa_1_0, cnsa_2_0;
```

The CLI in `__main__.py` stages publication. `evidence.py` adapts local inputs and records provenance. The shared package supplies parsing, storage, correlation, policy evaluation and detailed exports.
