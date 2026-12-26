"""Keep the source of each association explicit. SAN coverage alone is insufficient."""
import json
from collections import defaultdict


def wildcard(name):
    return "*." + name.partition(".")[2]


def inventory(db):
    certs = {r["cert_id"]: dict(r) for r in db.execute("SELECT * FROM certificates")}
    by_san = defaultdict(set)
    for cid, pattern in db.execute("SELECT * FROM sans ORDER BY pattern"):
        certs[cid].setdefault("dns_names", []).append(pattern)
        by_san[pattern].add(cid)
    for fqdn, zone in db.execute("SELECT * FROM names ORDER BY zone,fqdn"):
        dns_rows = db.execute("SELECT * FROM dns WHERE fqdn=? ORDER BY rrtype", (fqdn,)).fetchall()
        proxied = any(d["proxied"] for d in dns_rows)
        declared = defaultdict(dict)
        configs = defaultdict(list)
        # Every endpoint is (layer, port); 443 is the default when the inventory has no port.
        for binding in db.execute("SELECT * FROM bindings WHERE fqdn=?", (fqdn,)):
            declared[(binding["layer"], binding["port"])][binding["cert_id"]] = binding
        for item in db.execute("SELECT * FROM tls WHERE fqdn=?", (fqdn,)):
            item = dict(item)
            for key in ("cipher_suites", "key_exchange", "signature_algorithms"):
                item[key] = json.loads(item[key])
            configs[(item["layer"], item["port"])].append(item)
        layers = set(declared) | set(configs)
        if proxied or any(layer == "edge" for layer, _ in layers):
            for port in {port for _, port in layers} or {443}:
                layers.update((("edge", port), ("origin", port)))
        candidates = by_san.get(fqdn, set()) | by_san.get(wildcard(fqdn), set())
        # A certificate already assigned on this hostname must not bleed into
        # other layers or sibling certificate rows as a supposed candidate.
        for assignment in declared.values():
            candidates.difference_update(assignment)
        for configs_for_layer in configs.values():
            candidates.difference_update(c["cert_id"] for c in configs_for_layer)
        for layer, port in sorted(layers or {("unknown", 443)}):
            bindings = declared[(layer, port)]
            explicit = set(bindings) | {c["cert_id"] for c in configs[(layer, port)] if c["cert_id"]}
            grouped = defaultdict(list)
            for config in configs[(layer, port)]:
                # Only a unique binding in the exact layer can supply an omitted ID.
                key = config["cert_id"]
                if not key and len(explicit) == 1 and len(bindings) == 1:
                    key = next(iter(bindings))
                grouped[key].append(config)
            for cid in sorted(explicit | set(grouped) or {""}):
                link = bindings.get(cid)
                cfg = grouped[cid]
                sources = {d["source"] for d in dns_rows} | {t["source"] for t in cfg}
                providers = {t["provider"] for t in cfg if t["provider"]}
                if link:
                    sources.add(link["source"])
                    if link["provider"]:
                        providers.add(link["provider"])
                if proxied and layer == "edge":
                    providers.add("Cloudflare")
                cert = certs.get(cid, {})
                if cert:
                    sources.add(cert["source"])
                rrtypes = sorted({d["rrtype"] for d in dns_rows})
                # A DNS query result does not attest that the zone was exported.
                owner = any(not r.startswith(("OBSERVED_", "NODATA_", "NXDOMAIN",
                                              "SERVFAIL", "REFUSED")) for r in rrtypes)
                yield {
                    "fqdn": fqdn, "zone": zone, "layer": layer, "port": port,
                    "provider": ", ".join(sorted(providers)), "cert_id": cid,
                    "dns_records": rrtypes, "owner_in_export": owner,
                    "proxied": proxied,
                    "sources": sorted(sources), "certificate": cert, "configurations": cfg,
                    "san_candidates": [certs[k] for k in sorted(candidates)],
                }
