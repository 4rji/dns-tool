"""What people read after a scan: hosts.csv, one row per name, and findings.md, what to fix first."""
import csv
import ipaddress
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

from dns_tool.reports import cell

from . import discover, web

CLOUDS = {"AWS": "https://ip-ranges.amazonaws.com/ip-ranges.json",
          "Google Cloud": "https://www.gstatic.com/ipranges/cloud.json"}
LEGACY = {"SSL3.0", "TLS1.0", "TLS1.1"}
LATE = 15  # days left: automatic renewals happen well before
TAKEN = "address used by another organization"


# ------------------------------------------------------------------ hosting
def cloud_ranges(notes):
    """Addresses that the big clouds publish as theirs: they tell in which console to look."""
    published = {}
    for provider, url in CLOUDS.items():
        try:
            published[provider] = discover.fetch(url, {}, 60, dict)["prefixes"]
        except (*discover.FETCH_ERRORS, KeyError) as exc:
            notes.append(f"{provider} address ranges unavailable ({exc}); the hosting column is incomplete")
    return parse_ranges(published)


def parse_ranges(published):
    return [(ipaddress.ip_network(item.get("ip_prefix") or item["ipv4Prefix"]), provider,
             item.get("region") or item.get("scope") or "")
            for provider, items in published.items() for item in items if "ip_prefix" in item or "ipv4Prefix" in item]


def _hosting(address, ranges):
    if discover.inside([address], discover.CLOUDFLARE):
        return "Cloudflare", ""
    ip = ipaddress.ip_address(address)
    found = [r for r in ranges if ip in r[0]]
    return max(found, key=lambda r: (r[0].prefixlen, r[2] != "GLOBAL"))[1:] if found else ("", "")


# ---------------------------------------------------------------- hosts.csv
def hosts(disc, results, external=True, previous=None, ranges=(), now=None, services=()):
    """One row per name, in the order of the domains file."""
    now = now or datetime.now(timezone.utc)
    ports, versions, leaf, failed, others = defaultdict(set), defaultdict(set), {}, set(), defaultdict(list)
    for result in results:
        name, port = result["fqdn"], result["port"]
        if "third_party" in result:
            others[name] += result["third_party"]["dns_names"]
        elif result["layer"] == "origin":
            continue  # the row tells what the public sees; the page has the server behind
        elif result["tls"] or result["certs"]:
            ports[name].add(port)
            versions[name].update(t["tls_version"] for t in result["tls"])
            own = [c for c in result["certs"] if c["fqdn"]]
            if own and (port == 443 or name not in leaf):
                leaf[name] = own[0]
        else:
            failed.add(name)

    rows, pages = [], web.by_host(services)
    for name, entry in disc.names.items():
        records, cert = entry.get("records", {}), leaf.get(name)
        addresses = records.get("A", []) + records.get("AAAA", [])
        state = _state(name, entry, addresses, others[name], versions[name] or cert, name in failed, external)
        hosting, region = _hosting(addresses[0], ranges) if addresses else ("", "")
        sites = pages.get(name, [])
        rows.append({
            "domain": max((d for d in disc.domains if name == d or name.endswith("." + d)), key=len),
            "hostname": name, "state": state,
            "change_since_previous_scan": "" if not previous or previous.get(name) == state else
                                          "was: " + previous[name] if name in previous else "new",
            "addresses": " ".join(addresses), "alias": " ".join(records.get("CNAME", [])),
            "hosting": hosting, "region": region, "cdn": entry.get("cdn") or "",
            "tls_ports": " ".join(map(str, sorted(ports[name]))), "tls_versions": " ".join(sorted(versions[name])),
            "legacy_tls": "yes" if versions[name] & LEGACY else "",
            "key": f"{cert['key_algorithm']} {cert['curve'] or cert['key_size'] or ''}".strip() if cert else "",
            "issuer": cert["issuer"] if cert else "", "expires": cert["expiration_date"][:10] if cert else "",
            "days_to_expiry": _days_left(cert, now) if cert else "",
            "certificate_covers_name": ("yes" if _covers(cert, name) else "no") if cert else "",
            "third_party_certificate_names": " ".join(dict.fromkeys(others[name])),
            "web_ports": " ".join(str(s["port"]) for s in sites),
            "web_title": next((s["title"] for s in sites if s["title"]), ""),
            "web_software": " | ".join(map(web.label, web.merged(sites))),
            "sources": " ".join(sorted(entry["sources"])),
        })
    return sorted(rows, key=lambda r: (disc.domains.index(r["domain"]), r["hostname"].split(".")[::-1]))


def _state(name, entry, addresses, others, tls, failed, external):
    if name.startswith("*."):
        return "certificate wildcard"
    if others:
        return TAKEN
    if "dangling_cname" in entry["classes"]:
        return "broken alias"
    if entry["rcode"] == "NXDOMAIN":
        return "no longer exists"
    if addresses:
        if external and not discover.public(addresses[0]):
            return "private address"
        return "live, TLS" if tls else "live, TLS handshake fails" if failed else "live, no TLS"
    return "exists, no address" if entry["rcode"] == "NOERROR" else "no DNS answer"


def _covers(cert, name):
    return bool({name, "*." + name.partition(".")[2]}.intersection(cert["dns_names"]))


def _days_left(cert, now):
    return (datetime.fromisoformat(cert["expiration_date"]) - now).days if cert["expiration_date"] else ""


def write_hosts(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, rows[0])
        writer.writeheader()
        writer.writerows({k: cell(v) for k, v in row.items()} for row in rows)


# -------------------------------------------------------------- findings.md
def findings(rows, results, disc, scan):
    """What to fix, the most urgent first. Kinds of problem without cases are left out."""
    now, domain = scan["finished"], {row["hostname"]: row["domain"] for row in rows}
    position = {row["hostname"]: i for i, row in enumerate(rows)}
    results = sorted(results, key=lambda r: (position[r["fqdn"]], r["port"]))
    services = {(r["fqdn"], r["port"], r["layer"]): {t["tls_version"] for t in r["tls"]} for r in results if r["tls"]}
    taken = {(r["fqdn"], r["ip"]): r["third_party"] for r in results if "third_party" in r}
    compliant = any(total["COMPLIANT"] for total in scan["counts"].values())
    sections = []

    if taken:
        sections.append((f"Hosts that answer with another organization's certificate ({len({h for h, _ in taken})})",
            "The address in your DNS now serves somebody else. That usually means it was released and the provider gave "
            "it to another customer. Whoever holds it can publish content under your name and could obtain a "
            "certificate for that hostname. These hosts got one TLS handshake and were then left alone.",
            "**Action:** check in the provider's console whether the address is still yours. If it is not, delete the "
            "DNS record or point it to an address you hold.",
            _table(("Hostname", "Address", "Certificate issued to", "Valid until"),
                   [(f"`{host}`", ip, cert["dns_names"][0], _until(cert, now)) for (host, ip), cert in taken.items()])))
    copied = [t for t in disc.transfers if t["result"] == "open"]
    if copied:
        sections.append((f"Name servers that give away the whole zone ({len(copied)})",
            "They sent a full copy of the zone (AXFR) to this scanner, so probably to anybody who asks. It lists every "
            "name at once, including internal and forgotten ones.",
            "**Action:** allow zone transfers only to your secondary servers, by address or with a TSIG key "
            "(`allow-transfer` in BIND).",
            _table(("Zone", "Name server", "Address", "Names received"),
                   [(f"`{t['zone']}`", t["server"], t["address"], t["names"]) for t in copied])))
    silent = [r for r in rows if r["state"] in ("live, no TLS", "live, TLS handshake fails") and not r["alias"]]
    if silent:
        sections.append((f"Fixed addresses without a usable service ({len(silent)})",
            "They have an address record and no alias, and no TLS service completed on the ports tested. From outside "
            "it is not possible to tell whether the address is still yours. If it was released, another customer of "
            "the provider can get it.",
            "**Action:** look for each address in the console of its provider (`hosting` and `region` in `hosts.csv`) "
            "and delete the record if the address is no longer reserved."
            + (" The `web_title` and `web_software` columns tell what the marked ones show without TLS."
               if any(r["web_ports"] for r in silent) else ""), _by_domain(silent, " (answers over plain HTTP)")))
    late, wrong = {}, {}
    for r in results:
        for cert in (c for c in r["certs"] if c["fqdn"]):
            label = (r["fqdn"] + (f":{r['port']}" if r["port"] != 443 else "")
                     + (" (origin)" if r["layer"] == "origin" else ""))
            if cert["expiration_date"] and _days_left(cert, now) < LATE:
                late.setdefault((r["fqdn"], r["layer"], cert["cert_id"]), (label, cert))
            if cert["dns_names"] and not _covers(cert, r["fqdn"]):
                wrong.setdefault((r["fqdn"], r["layer"], cert["cert_id"]), label)
    if late:
        sections.append((f"Certificates expired or about to expire ({len(late)})",
            f"Automatic renewals happen well before the last {LATE} days, so check why these did not.",
            _table(("Hostname", "Valid until", "Issuer"), [(f"`{label}`", _until(cert, now), _organization(cert["issuer"]))
                   for label, cert in sorted(late.values(), key=lambda x: x[1]["expiration_date"])])))
    if wrong:
        sections.append((f"Certificates that do not cover their hostname ({len(wrong)})",
            "Browsers show a warning on these hosts: " + ", ".join(f"`{label}`" for label in wrong.values()) + "."))
    old = [key for key, versions in services.items() if versions & LEGACY]
    if old:
        sections.append((f"Services that accept TLS 1.1 or older ({len(old)} of {len(services)})",
            "**Action:** require TLS 1.2 or newer. Hosts that share a load balancer policy are fixed together, and "
            "Cloudflare has one setting per zone. They are marked in the `legacy_tls` column of `hosts.csv`.",
            _table(("Domain", "TLS services", "Accept TLS 1.1 or older"), [
                (f"`{d}`", total, sum(domain[k[0]] == d for k in old)) for d in disc.domains
                if (total := sum(domain[k[0]] == d for k in services))])))
    if any(m["spf"].startswith(("missing", "broken")) or m["dmarc"] in ("missing", "none") for m in scan["mail"].values()):
        fix = any(m["spf"].startswith("broken") for m in scan["mail"].values())
        sections.append(("Mail records",
            "**Action:** " + ("fix the broken SPF records first. In" if fix else "in") + " domains that send no mail, "
            "publish `v=spf1 -all` and a DMARC policy of `reject`, so nobody can send in their name.",
            _table(("Domain", "Receives mail", "SPF", "DMARC policy", "CAA"),
                   [(f"`{d}`", m["mx"], m["spf"], m["dmarc"], m["caa"]) for d, m in scan["mail"].items()])))
    broken = [r for r in rows if r["state"] == "broken alias"]
    if broken:
        sections.append((f"Broken aliases ({len(broken)})",
            "They point to a name that no longer exists, to themselves, or to a CDN that stopped serving them. If "
            "somebody else can register the target, they take over the hostname.",
            "**Action:** delete them or point them to a working service. The `alias` column of `hosts.csv` has each "
            "target.", _by_domain(broken)))
    private = [r for r in rows if r["state"] == "private address"]
    if private:
        sections.append((f"Internal addresses in public DNS ({len(private)})",
            ", ".join(f"`{r['hostname']}` ({r['addresses'].split()[0]})" for r in private) + ".",
            "**Action:** move them to internal DNS."))
    if scan["counts"]:
        sections.append(("CNSA",
            "`index.html` explains every row. Unknown means that some evidence is missing, normally the zone export or "
            "a TLS answer. For hosts behind a CDN the result describes the CDN, not the server behind it.",
            _table(("Profile", "Non-compliant", "Unknown", "Compliant"), [
                (p.replace("cnsa_", "CNSA ").replace("_", "."), t["NON-COMPLIANT"], t["UNKNOWN"], t["COMPLIANT"])
                for p, t in scan["counts"].items()])))

    start, end = scan["started"], scan["finished"]
    changes = [r["change_since_previous_scan"] for r in rows]
    intro = [
        "# " + ("External" if scan["external"] else "Internal") + " DNS and TLS exposure: findings",
        "Scope: " + ", ".join(f"`{d}`" for d in disc.domains) + " and every subdomain found.\n"
        f"Scanned from {'outside' if scan['external'] else 'the internal network'} on {start:%Y-%m-%d}, {start:%H:%M} "
        f"to {end:%H:%M} UTC.",
        f"**Summary.** {_count(len(rows), 'name')}, {sum(bool(r['addresses']) for r in rows)} with an address and "
        f"{_count(len(services), 'TLS service')}."
        + (" Start with the hosts that answer with another organization's certificate." if taken else "")
        + (" No TLS service meets CNSA 1.0 or 2.0." if services and scan["counts"] and not compliant else ""),
    ]
    if scan["previous"]:
        intro.append(f"Compared with the previous scan there are {_count(changes.count('new'), 'new name')} and "
                     f"{sum(c.startswith('was') for c in changes)} with a different state "
                     "(`change_since_previous_scan` in `hosts.csv`).")
    intro.append("`hosts.csv` has one row per name and `index.html` the CNSA assessment. The page counts fewer names because "
                 "it leaves out those without a DNS record to assess. The other files are the evidence.")
    children = [n for n, e in sorted(disc.names.items()) if "delegation" in e.get("classes", [])]
    asked = Counter(t["result"] for t in disc.transfers)
    notes = [*disc.notes,
             *(["Zone transfers (AXFR) were requested once per zone and name server: "
                + ", ".join(f"{number} {result}" for result, number in sorted(asked.items())) + "."] if asked else []),
             *(["These subdomains are DNS zones of their own: " + ", ".join(f"`{c}`" for c in children)
                + ". Export each one for a complete list of names."] if children else []),
             *([f"The home page of {_count(scan['web'], 'web service')} was opened once to identify its software: "
                "`web_software` in `hosts.csv`, and `web.html` with the detail. Nothing was logged into and no other page "
                "was requested. Software that hides itself is not listed."] if scan.get("web") is not None else []),
             "Names come from certificate logs, earlier scans and, if it was used, a word list. A name with no public "
             "trace that is hard to guess only appears in a zone export.",
             f"TLS was tested on ports {scan['ports'].replace(',', ', ')}, on the first address of each name. The other "
             "addresses got one handshake, to see who answers."]
    blocks = [*intro]
    for number, (title, *paragraphs) in enumerate(sections, 1):
        blocks += [f"## {number}. {title}", *paragraphs]
    return "\n\n".join([*blocks, "## Notes", "\n".join(f"- {note}" for note in notes)]) + "\n"


def _count(number, noun):
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _until(cert, now):
    return cert["expiration_date"][:10] + (" (expired)" if _days_left(cert, now) < 0 else "")


def _organization(issuer):
    found = re.search(r"\bO=((?:\\.|[^,\\])+)", issuer)
    return found.group(1).replace("\\", "") if found else issuer


def _table(header, rows):
    lines = [header, ["---"] * len(header), *rows]
    return "\n".join("| " + " | ".join(str(v).replace("|", "\\|") for v in line) + " |" for line in lines)


def _by_domain(rows, web_mark=""):
    groups = defaultdict(list)
    for row in rows:
        groups[row["domain"]].append(f"`{row['hostname']}`" + (web_mark if row["web_ports"] else ""))
    return "\n".join(f"- **{d}** ({len(names)}): {', '.join(names)}" for d, names in groups.items())
