#!/usr/bin/env python3
"""Per-domain summary of one dns_tool scan: index.html (tabs by domain) and cnsa-fqdns.csv.

    python3 summary_builder.py [SCAN_FOLDER] [options]

Without options it builds reports/summary from the newest scan in output/. The script only
reads files: inventory.csv, hosts.csv, findings.md and web.json from the scan folder, the scope file of the scan
(--domains) with the notes.txt next to it, and policies/cnsa.yaml. It makes no network connection.
"""
import argparse
import csv
import html
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import NamedTuple

import yaml

from cnsa_scan import web
from dns_tool.imports import load_domains

HERE = Path(__file__).resolve().parent
REPO = HERE
TOOL = HERE
ADVISORY = ("https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/"
            "CSA_Immediate_Actions_Push_Toward_PQC.PDF")


def arguments(argv):
    p = argparse.ArgumentParser(description="Per-domain summary page of one dns_tool scan")
    p.add_argument("scan", nargs="?", type=Path, help="scan folder (default: the newest one in output/)")
    p.add_argument("--domains", type=Path, default=TOOL / "domains.txt",
                   help="scope file the scan used; a notes.txt next to it goes to the page")
    p.add_argument("--group", action="append", metavar="DOMAIN",
                   help="domain with its own tab (repeatable; default: every line of --domains)")
    p.add_argument("--primary", action="append", metavar="DOMAIN",
                   help="domain to highlight and show first (repeatable)")
    p.add_argument("--request", help="plain text for 'The request' box (default: the CNSA task)")
    p.add_argument("--title", default="DNS & SSL Inventory · CNSA exposure")
    p.add_argument("--hide-www-seeds", action="store_true",
                   help="leave out the www.<line> names the scanner adds for each scope line when they do not exist")
    p.add_argument("--out", type=Path, default=HERE / "reports" / "summary",
                   help="folder for index.html and cnsa-fqdns.csv")
    return p.parse_args(argv)


def newest_scan():
    found = max((TOOL / "output").glob("[0-9]*Z/hosts.csv"), default=None)
    return found.parent if found else sys.exit("no scan in output/: give the folder of one")


ARGS = arguments(sys.argv[1:])
SCAN = (ARGS.scan or newest_scan()).resolve()
PRIMARY = tuple(ARGS.primary or ())
COLORS = ("#4a6a8c", "#a05f48", "#5c7f62", "#3f7a72", "#7b5e8a", "#93763a", "#93596a")
DEPRECATED = {"SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1"}

e = html.escape


# ------------------------------------------------------------------ inputs
def lines(path):
    if not path.exists():
        return []
    return [x.strip() for x in path.read_text(encoding="utf-8").splitlines()
            if x.strip() and not x.lstrip().startswith("#")]


SCOPE = list(load_domains(ARGS.domains))
GROUPS = list(dict.fromkeys(g.lower().rstrip(".") for g in ARGS.group)) if ARGS.group else SCOPE
DOMAINS = [d for d in PRIMARY if d in GROUPS] + [d for d in GROUPS if d not in PRIMARY]
NOTES = lines(ARGS.domains.with_name("notes.txt"))
POLICY = yaml.safe_load((TOOL / "policies" / "cnsa.yaml").read_text(encoding="utf-8"))["profiles"]


def approved(profile):
    versions = POLICY[profile]["versions"]
    suites = {s for v in versions.values() for s in v["suites"]}
    groups = {g for v in versions.values() for s in v["suites"].values() for g in s.get("exchanges", [])}
    return set(versions), suites, groups


V1, S1, G1 = approved("cnsa_1_0")
V2, S2, G2 = approved("cnsa_2_0")


def slug(domain):
    return re.sub(r"[^a-z0-9]+", "-", domain.lower()).strip("-")


def color(domain):
    return COLORS[DOMAINS.index(domain) % len(COLORS)]


def domain_of(name):
    name = re.sub(r"(:\d+)?( \(origin\))?$", "", name.lower()).rstrip(".").lstrip("*.")  # findings add ":993"
    found = [d for d in DOMAINS if name == d or name.endswith("." + d)]
    return max(found, key=len) if found else None


def split(value):
    return [x for x in (value or "").split(" | ") if x]


# --------------------------------------------------------------- findings.md
def sections(md):
    """Body of each '## n. Title (count)' section by its title: the numbers change with what was found."""
    out = {}
    for block in re.split(r"^## ", md, flags=re.M)[1:]:
        title, _, body = block.partition("\n")
        out[re.sub(r"^\d+\.\s*|\s*\([^)]*\)\s*$", "", title.strip())] = body
    return out


def table(body):
    rows = [[c.strip().strip("`") for c in line.strip().strip("|").split("|")]
            for line in body.splitlines() if line.startswith("|") and not re.match(r"\|\s*-", line)]
    return rows[1:]


def ticks(text):
    return re.findall(r"`([^`]+)`", text)


FINDINGS = (SCAN / "findings.md").read_text(encoding="utf-8")
SEC = sections(FINDINGS)
TITLES = {"1": "Hosts that answer with another organization's certificate",
          "2": "Fixed addresses without a usable service", "3": "Certificates expired or about to expire",
          "4": "Certificates that do not cover their hostname", "6": "Mail records", "7": "Broken aliases",
          "8": "Internal addresses in public DNS", "9": "CNSA", "10": "Name servers that give away the whole zone"}
KNOWN_SECTIONS = {*TITLES.values(), "Services that accept TLS 1.1 or older", "Notes"}  # TLS 1.1 comes from inventory.csv
UNCLASSIFIED = [f"The section \u201c{t}\u201d of findings.md is not shown on this page." for t in SEC if t not in KNOWN_SECTIONS]
SEC = {**SEC, **{k: SEC.get(v, "") for k, v in TITLES.items()}}  # the old numbers stay as short names
WINDOW = re.search(r"Scanned from outside on (\S+?),(?: from \S+,)? (\S+) to (\S+) UTC", FINDINGS)
PORTS = re.search(r"TLS was tested on ports ([^,]+(?:, [0-9]+)*)", FINDINGS)

per = defaultdict(lambda: defaultdict(list))
for host, addr, issued, valid in table(SEC.get("1", "")):
    per[domain_of(host)]["third"].append((host, addr, issued, valid))
for key, sec in (("fixed", "2"), ("aliases", "7")):
    for line in SEC.get(sec, "").splitlines():
        if line.startswith("- **"):
            for host in ticks(line):
                per[domain_of(host)][key].append(host)
for host, valid, issuer in table(SEC.get("3", "")):
    per[domain_of(host)]["expiring"].append((host, valid, issuer))
for host in dict.fromkeys(ticks(SEC.get("4", ""))):
    per[domain_of(host)]["mismatch"].append(host)
for host, ip in re.findall(r"`([^`]+)` \(([^)]+)\)", SEC.get("8", "")):
    per[domain_of(host)]["private"].append((host, ip))
for zone, server, address, names in table(SEC.get("10", "")):
    per[domain_of(zone)]["axfr"].append((zone, server, address, names))
MAIL = {row[0]: row for row in table(SEC.get("6", "")) if len(row) == 5}
REGISTRATION = {d: date for date, d in re.findall(r"(\d{4}-\d\d-\d\d) \(`([^`]+)`\)", SEC.get("6", ""))}
MAIL_NOTES = {d: re.sub(r"`", "", m.group(0)) for m in
              re.finditer(r"Until its SPF record is fixed, the mail of `([^`]+)`[^\n]*", SEC.get("6", ""))
              for d in [m.group(1)]}
CNSA_TABLE = {row[0]: row[1:] for row in table(SEC.get("9", ""))}

# ------------------------------------------------------------- hosts.csv
HOSTS = list(csv.DictReader((SCAN / "hosts.csv").open(encoding="utf-8")))
SEEDS = {"www." + d for d in SCOPE} - set(SCOPE) if ARGS.hide_www_seeds else set()
HIDDEN = [r["hostname"] for r in HOSTS
          if r["hostname"] in SEEDS and r["state"] == "no longer exists" and r["sources"].split() == ["scope"]]
HOSTS = [r for r in HOSTS if r["hostname"] not in HIDDEN]
HOST = {r["hostname"]: r for r in HOSTS}
WEB = (web.by_host(json.loads((SCAN / "web.json").read_text(encoding="utf-8"))["services"])
       if (SCAN / "web.json").exists() else None)  # None: a scan without the web fingerprint
BY_DOMAIN = defaultdict(list)
for r in HOSTS:
    BY_DOMAIN[domain_of(r["hostname"]) or r["domain"]].append(r)
# Aliases whose TLS handshake fails: findings.md lists only the names without an alias (fixed addresses).
listed = {h for found in per.values() for h in found["fixed"]}
for r in HOSTS:
    if r["state"] == "live, TLS handshake fails" and r["hostname"] not in listed:
        per[domain_of(r["hostname"])]["handshake"].append((r["hostname"], r["alias"]))
KNOWN_STATES = {"live, TLS", "live, TLS handshake fails", "live, no TLS", "private address", "broken alias",
                "address used by another organization", "no longer exists", "exists, no address", "no DNS answer",
                "certificate wildcard"}
UNCLASSIFIED += [f"{n} names have the state \u201c{s}\u201d, which has no rule." for s, n in
                 Counter(r["state"] for r in HOSTS).items() if s not in KNOWN_STATES]
UNCLASSIFIED += [f"{kind}: {', '.join(x if isinstance(x, str) else x[0] for x in found)} (outside the listed domains)."
                 for d in list(per) if d not in DOMAINS for kind, found in per[d].items() if found]
SOURCES = {"scope": "the requested list", "previous-scan": "earlier scans", "redirect": "redirects of your web pages", "ct": "certificate transparency logs",
           "wordlist": "a word list", "subfinder": "subfinder", "zone": "zone exports", "export": "DNS exports",
           "origins": "the origins file", "san": "names inside the certificates found",
           "delegation": "DNS delegations"}
USED = {t.split(":")[0] for r in HOSTS for t in r["sources"].split()}
if re.search(r"brute force|word list queries", SEC.get("Notes", "")):  # the list ran even if it found nothing new
    USED.add("wordlist")


# ----------------------------------------------------------- inventory.csv
def key_label(r):
    if r["key_algorithm"].startswith("ML-DSA"):
        return r["key_algorithm"]
    if r["key_algorithm"] == "ECDSA":
        return f"ECDSA {r['curve'] or r['key_size']}"
    return f"{r['key_algorithm']}-{r['key_size']}"


def issuer_label(dn):
    parts = dict(p.replace("\\,", ",").split("=", 1) for p in re.split(r"(?<!\\),(?=[A-Z]+=)", dn) if "=" in p)
    org, cn = parts.get("O", ""), parts.get("CN", "")
    if not (org and cn) or cn.lower().startswith(org.split()[0].strip(",.").lower()):
        return cn or org or dn
    return f"{org} {cn}" if len(cn) <= 6 else f"{cn} ({org})"


def served_by(r):
    if r["provider"]:
        return f"{r['provider']} edge"
    return HOST.get(r["fqdn"], {}).get("hosting") or "Direct"


SERVICES = []
for r in csv.DictReader((SCAN / "inventory.csv").open(encoding="utf-8")):
    if not r["key_algorithm"]:
        continue
    suites, groups, versions = split(r["cipher_suites"]), split(r["key_exchange"]), split(r["tls_version"])
    SERVICES.append({
        "domain": domain_of(r["fqdn"]) or r["zone"], "fqdn": r["fqdn"], "port": r["port"],
        "edge": bool(r["provider"]), "served": served_by(r), "key": key_label(r),
        "issuer": issuer_label(r["issuer"]), "expires": r["expiration_date"][:10],
        "versions": versions, "suites": suites, "groups": groups,
        "bad_suites": [s for s in suites if s not in S1],
        "bad_groups": [g for g in groups if g not in G1 | G2],
        "legacy": bool(DEPRECATED & set(versions)),
        "cnsa1": r["cnsa_1_0"], "cnsa2": r["cnsa_2_0"],
    })

CONFIGS = {}
for domain in DOMAINS:
    groups = defaultdict(list)
    for s in SERVICES:
        if s["domain"] == domain:
            groups[(s["key"], tuple(s["versions"]), tuple(s["suites"]), tuple(s["groups"]), s["edge"])].append(s)
    ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    CONFIGS[domain] = []
    for i, (k, members) in enumerate(ordered):
        name = chr(ord("A") + i) if i < 26 else f"Z{i}"
        for s in members:
            s["config"] = name
        CONFIGS[domain].append({"name": name, "key": k[0], "versions": list(k[1]), "suites": list(k[2]),
                                "groups": list(k[3]), "edge": k[4], "members": members})


# ----------------------------------------------------------- HTML helpers
def key_labels(profile):
    out = set()
    for alg, rule in POLICY[profile]["keys"].items():
        if alg == "ECDSA":
            out |= {f"ECDSA {c}" for c in rule.get("curves", [])}
        elif alg == "RSA":
            out |= {f"RSA-{b}" for b in rule["bits"]}
        else:
            out.add(alg)
    return out


K1, K2 = key_labels("cnsa_1_0"), key_labels("cnsa_2_0")


def key_class(k):
    return "both" if k in K2 else "c1" if k in K1 else "no"


def other_keys(svc):
    """Services whose key is neither RSA-2048 nor ECDSA P-256, as a phrase."""
    c = Counter(s["key"] for s in svc if s["key"] not in ("RSA-2048", "ECDSA P-256"))
    if not c:
        return ""
    detail = ", ".join(f"{v} {k}" for k, v in c.most_common())
    if all(key_class(k) != "no" for k in c):
        return f"{num(sum(c.values()))} a key that CNSA 1.0 allows ({detail})"
    return f"{num(sum(c.values()))} another key ({detail})"


def suite_class(s):
    return "both" if s in S2 else "c1" if s in S1 else "no"


def group_class(g):
    if g in G2:
        return "both"
    if g in G1:
        return "c1"
    return "pq" if "MLKEM" in g.upper().replace("-", "") else "no"


def version_class(v):
    return "both" if v in V2 else "c1" if v in V1 else "no"


TIPS = {"both": "On the CNSA 1.0 and CNSA 2.0 lists", "c1": "On the CNSA 1.0 list only",
        "pq": "Post-quantum hybrid, not on the CNSA list", "no": "Not on the CNSA list"}


def chip(text, cls, tip=None):
    return f'<span class="chip {cls}" title="{e(tip or TIPS.get(cls, ""))}">{e(text)}</span>'


def chips(items, classify, keep_order=False):
    order = {"both": 0, "c1": 1, "pq": 2, "no": 3}
    items = items if keep_order else sorted(items, key=lambda x: order[classify(x)])
    return "".join(chip(x, classify(x)) for x in items)


def version_span(versions):
    nums = [v.replace("TLS", "") for v in versions if v.startswith("TLS")]
    if not nums:
        return " ".join(versions)
    return f"TLS {nums[0]}–{nums[-1]}" if len(nums) > 1 else f"TLS {nums[0]}"


def num(n):
    return f"{n:,}"


def plural(n, word, many=None):
    return f"{num(n)} {word if n == 1 else (many or word + 's')}"


def link_count(n, href):
    return f'<a href="#{href}">{num(n)}</a>' if n else '<span class="muted">—</span>'


def dom_dot(d):
    return f'<span class="dot" style="--d:{color(d)}"></span>'


def stats(domain):
    svc = [s for s in SERVICES if s["domain"] == domain]
    rows = BY_DOMAIN.get(domain, [])
    return {
        "names": len(rows), "addressed": sum(1 for r in rows if r["addresses"]), "services": len(svc),
        "rsa": sum(1 for s in svc if s["key"] == "RSA-2048"),
        "p256": sum(1 for s in svc if s["key"] == "ECDSA P-256"),
        "otherkey": sum(1 for s in svc if s["key"] not in ("RSA-2048", "ECDSA P-256")),
        "badsuite": sum(1 for s in svc if s["bad_suites"]),
        "legacy": sum(1 for s in svc if s["legacy"]),
        "ok1": sum(1 for s in svc if s["cnsa1"] == "COMPLIANT"),
        "ok2": sum(1 for s in svc if s["cnsa2"] == "COMPLIANT"),
        "configs": len(CONFIGS.get(domain, [])), "svc": svc,
    }


STATS = {d: stats(d) for d in DOMAINS}
TOTAL = {k: sum(STATS[d][k] for d in DOMAINS) for k in
         ("names", "addressed", "services", "rsa", "p256", "otherkey", "badsuite", "legacy", "ok1", "ok2")}


# ------------------------------------------------------ what needs attention
# Each rule returns {column: reasons}. A domain with a reason is red in that table and its "?" shows the reasons.
class Point(NamedTuple):
    """One block of a "?". The texts are HTML: <b> marks the problem and <code> the names."""
    level: str  # bad (red): fix it first. warn (orange): check it. info (blue): context
    title: str
    items: list
    risk: str = ""
    fix: str = ""


LEVELS = ("bad", "warn", "info")
COLUMNS = {"third": "Another organization's certificate", "aliases": "Broken aliases", "fixed": "Fixed address, no TLS service",
           "expiring": "Expired or expiring certificate", "mismatch": "Certificate does not cover the name",
           "private": "Private address in public DNS", "handshake": "TLS handshake fails", "axfr": "Zone given to anybody"}


def strong(x):
    return f"<b>{e(str(x))}</b>"


def code(x):
    return f"<code>{e(x)}</code>"


def and_or(items, word):
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} {word} {items[-1]}"


def allowed_keys(profile):
    return [x for alg, rule in POLICY[profile]["keys"].items() for x in
            ([f"RSA {b}" for b in rule["bits"]] if alg == "RSA" else
             [f"ECDSA {c}" for c in rule.get("curves", [])] if alg == "ECDSA" else [alg])]


def cnsa_reasons(d):
    """Red: a certificate key outside the CNSA lists, or TLS 1.1 or older."""
    s, why = STATS[d], {}
    count = Counter(x["key"] for x in s["svc"] if key_class(x["key"]) == "no")
    first = [k for k in ("RSA-2048", "ECDSA P-256") if k in count]
    keys = first + sorted(k for k in count if k not in first)
    if keys:
        used = [f"{strong(num(count[k]))} {'service uses' if count[k] == 1 else 'services use'} "
                f"a{'n' if k[0] in 'AEIMOR' else ''} {strong(k)} certificate" for k in keys]
        why["key"] = Point("bad", "Certificate key", [
            f"{and_or(used, 'and')}. {'That key is not' if len(keys) == 1 else 'Neither key is' if len(keys) == 2 else 'None of them is'}"
            " on the CNSA lists."],
            fix=f"Reissue with {and_or([strong(k) for k in allowed_keys('cnsa_1_0')], 'or')} for CNSA 1.0, "
                f"or with {and_or([strong(k) for k in allowed_keys('cnsa_2_0')], 'or')} for CNSA 2.0.")
    if s["legacy"]:
        why["legacy"] = Point("bad", "Old TLS version", [
            f"{strong(num(s['legacy']))} {'service accepts' if s['legacy'] == 1 else 'services accept'} {strong('TLS 1.1 or older')}."],
            fix=f"Require {strong('TLS 1.2 or newer')}.")
    if why:
        if s["badsuite"]:
            why["suites"] = Point("warn", "Cipher suites", [
                f"{strong(num(s['badsuite']))} {'service also offers' if s['badsuite'] == 1 else 'services also offer'} "
                f"cipher suites that are {strong('not on the CNSA list')}."])
        why["configs"] = Point("info", "Work to do", [f"{strong(plural(s['configs'], 'configuration'))} to fix."])
    return why


def dmarc_policy(d):
    """Own policy, or the one inherited from the closest parent domain in the scan."""
    while d:
        if d in MAIL and MAIL[d][3] != "missing":
            return MAIL[d][3]
        d = d.partition(".")[2]
    return "missing"


def finding_reasons(d):
    """Red: at least one finding outside CNSA."""
    p, why = per[d], {}

    def names(items):
        items = sorted(x if isinstance(x, str) else x[0] for x in items)
        return f": {', '.join(map(code, items))}." if len(items) <= 4 else "."

    def several(key, level, one, many, **more):
        if p[key]:
            why[key] = [Point(level, COLUMNS[key], [f"{strong(num(len(p[key])))} {one if len(p[key]) == 1 else many}{names(p[key])}"], **more)]

    if p["third"]:
        why["third"] = [Point("bad", COLUMNS["third"], [f"{code(h)} ({code(a)}) answers with the certificate of {strong(i)}."
                                                        for h, a, i, _ in p["third"]],
                              risk="If the address is no longer yours, whoever holds it can publish content under your name.")]
    if p["axfr"]:
        why["axfr"] = [Point("bad", COLUMNS["axfr"], [f"{code(server)} gives a {strong('full copy of the zone')} {code(zone)} to anybody who asks."
                                                      for zone, server, _, _ in p["axfr"]],
                             fix="Allow zone transfers only to your secondary servers.")]
    for level, title, verb, expired in (("bad", "Expired certificate", "expired", True),
                                        ("warn", "Certificate about to expire", "expires", False)):
        found = [(h, v.split()[0]) for h, v, _ in p["expiring"] if ("expired" in v) == expired]
        if found:
            why.setdefault("expiring", []).append(Point(
                level, title, [f"The certificate of {code(h)} {verb} on {strong(day)}." for h, day in found],
                fix="Check its renewal and deployment."))
    several("aliases", "bad", "alias points to a target that does not work", "aliases point to a target that does not work",
            risk="If somebody else can register the target, they take over the hostname.")
    several("fixed", "warn", "name with a fixed address had no TLS service on the tested ports",
            "names with a fixed address had no TLS service on the tested ports",
            risk="If an address was released, another customer of the provider can get it.")
    several("mismatch", "warn", "certificate does not cover the hostname", "certificates do not cover the hostname",
            risk="Browsers show a warning.")
    several("handshake", "warn", "alias answers but its TLS handshake fails", "aliases answer but their TLS handshake fails",
            fix="Check that the service is still yours and in use.")
    if p["private"]:
        why["private"] = [Point("warn", COLUMNS["private"], [f"{code(h)} publishes the private address {strong(ip)} in public DNS."
                                                             for h, ip in p["private"]], fix="Move the record to internal DNS.")]
    if d in MAIL:
        receives, spf, dmarc = MAIL[d][1:4]
        if spf.startswith("broken"):
            why["spf"] = [Point("warn", "SPF", [f"The SPF record is {strong(spf)}."])]
        elif spf.startswith("missing") and (receives == "yes" or dmarc_policy(d) in ("missing", "none")):
            why["spf"] = [Point("warn", "SPF", [f"There is {strong('no SPF record')}."],
                                fix="" if receives == "yes" else f"The domain receives no mail: publish {code('v=spf1 -all')}.")]
        elif spf in ("ends in +all", "ends in all"):
            why["spf"] = [Point("bad", "SPF", [f"The SPF record {strong(spf)}, so any server can send mail in its name."])]
        policy = dmarc_policy(d)
        if policy in ("missing", "none") or policy.startswith("broken"):
            text = {"missing": f"The scan found {strong('no DMARC policy')} for this name or a parent domain",
                    "none": f"The DMARC policy is {strong('none')}"}.get(policy, f"The DMARC record is {strong(policy)}")
            why["dmarc"] = [Point("warn", "DMARC", [text + ", so receivers are not told to block forged mail."])]
    return why


def window_of(points):
    """What a button opens: data-why has the points as plain text, one per line, and the template has them in color."""
    plain = [html.unescape(re.sub(r"<[^>]+>", "", " ".join(x for x in (item, p.risk, p.fix) if x))) for p in points for item in p.items]
    blocks = "".join(f'<section class="pt {p.level}"><h4>{e(p.title)}</h4><ul>{"".join(f"<li>{x}</li>" for x in p.items)}</ul>'
                     + (f'<p class="risk">{p.risk}</p>' if p.risk else "") + (f'<p class="fix">{p.fix}</p>' if p.fix else "")
                     + "</section>" for p in points)
    return f'data-why="{e(chr(10).join(plain))}"', f"<template>{blocks}</template>"


def why_button(title, points, rule=False):
    """The "?" with the reasons."""
    data, template = window_of(sorted(points, key=lambda p: LEVELS.index(p.level)))
    label = f"What red means: {title}" if rule else f"Why {title} needs attention"
    return (f'<button type="button" class="why{" rule" if rule else ""}" aria-label="{e(label)}" '
            f'data-title="{"What red means here" if rule else e(title)}" {data}>?{template}</button>')


CNSA_WHY = {d: cnsa_reasons(d) for d in DOMAINS}
FINDING_WHY = {d: finding_reasons(d) for d in DOMAINS}


def red(on):
    return " attn" if on else ""


# ----------------------------------------------------------- technology
def web_button(name, shown, others, data, template=""):
    """The main software in a few words. A click opens the rest."""
    more = f" <b>+{others}</b>" if others else ""
    return (f'<button type="button" class="web" aria-label="{e(f"Technology of {name}")}" data-title="{e(name)}" {data}>'
            f"{e(shown)}{more}{template}</button>")


def web_cell(host):
    """What runs on a host: the application, or the closest to it that is known, and the web server."""
    name = host["hostname"]
    sites = (WEB or {}).get(name)
    if not sites:
        return ""
    software = web.merged(sites)
    groups = defaultdict(list)
    for item in software:
        groups[item["category"]].append(web.label(item))
    detail = [f"{s['url']} answers {s['status']}" + (f": {s['title']}" if s["title"] else "")
              + (f", and sends to {s['redirects_to']}" if s["redirects_to"] else "") + (f" ({s['note']})" if s["note"] else "")
              for s in sites] + [f"{group}: {', '.join(items)}" for group, items in groups.items()]
    # The CDN is already in the Hosting column: the title of the page says more.
    useful = [x for x in software if x["category"] not in web.MINOR and x["name"] not in (host["hosting"], host["cdn"])]
    main = useful[:1] + ([x for x in useful[1:] if x["category"] == "Web server"] or useful[1:])[:1]
    title = next((s["title"] for s in sites if s["title"]), "")
    shown = ", ".join(map(web.label, main)) or (
        f"“{title[:32].strip()}{'…' if len(title) > 32 else ''}”" if title else f"answers {sites[0]['status']}")
    return web_button(name, shown, len(software) - len(main), f'data-why="{e(chr(10).join(detail))}"')


def domain_web_cell(d):
    """The most used application and web server of a domain. The window has every product with its hosts."""
    products, versions, place = Counter(), defaultdict(lambda: defaultdict(list)), {}
    for host in BY_DOMAIN.get(d, []):
        for item in web.merged((WEB or {}).get(host["hostname"], [])):
            product = item["order"], item["category"], item["name"]
            products[product] += 1
            versions[product][web.label(item)].append(host["hostname"])
            place[item["category"]] = min(item["order"], place.get(item["category"], item["order"]))
    if not products:
        return '<span class="muted">—</span>'
    ranked = sorted(products, key=lambda x: (-products[x], x))
    main = [x for kinds in (("CMS", "Application"), ("Web server",)) for x in [y for y in ranked if y[1] in kinds][:1]] or ranked[:2]
    blocks = defaultdict(list)
    for product in sorted(ranked, key=lambda x: place[x[1]]):  # by category, and the most used first
        for label, hosts in sorted(versions[product].items(), key=lambda x: (-len(x[1]), x[0])):
            rest = f" and {num(len(hosts) - 8)} more" if len(hosts) > 8 else ""
            blocks[product[1]].append(f"{strong(label)}: {', '.join(map(code, hosts[:8]))}{rest}")
    return web_button(d, ", ".join(name for _, _, name in main), len(products) - len(main),
                      *window_of([Point("info", category, items) for category, items in blocks.items()]))


# ------------------------------------------------------------- overview
def overview():
    t = TOTAL
    window = f"{WINDOW.group(1)}, {WINDOW.group(2)}–{WINDOW.group(3)} UTC" if WINDOW else ""
    keys = [f"{num(t['rsa'])} use an RSA-2048 certificate", f"{num(t['p256'])} an ECDSA P-256 certificate"]
    if t["otherkey"]:
        keys.append(other_keys(SERVICES))
    verdict = ("No TLS service in scope meets CNSA 1.0 or CNSA 2.0." if not (t["ok1"] or t["ok2"])
               else f"{num(t['ok1'])} services meet CNSA 1.0 and {num(t['ok2'])} meet CNSA 2.0.")
    every = "Every one" if t["badsuite"] == t["services"] else f"{num(t['badsuite'])} of them"
    out = [f'''
<section class="hero">
  <div class="ask">
    <div class="eyebrow">The request</div>
    <p>{e(ARGS.request) if ARGS.request else f"""In response to the NSA Cybersecurity Advisory
    <a href="{e(ADVISORY)}">Immediate Actions Push Toward PQC</a> (1 Dec 2026): detect the FQDNs of
    <b>{" and ".join(e(d) for d in PRIMARY if d in DOMAINS) or "every domain in scope"}</b> that use <b>RSA-2048</b> or <b>ECDSA P-256</b>
    certificates, and any cipher suite that is not on the CNSA list."""}</p>
  </div>
  <p class="answer">{verdict} Of the {num(t["services"])} TLS services found, {", ".join(keys[:-1])} and {keys[-1]}.
  {every} also offers cipher suites that are not on the CNSA list.</p>
  <div class="kpis">
    <div class="kpi"><b>{num(t["services"])}</b><span>TLS services assessed</span></div>
    <div class="kpi bad"><b>{num(t["rsa"])}</b><span>RSA-2048 certificate</span></div>
    <div class="kpi bad"><b>{num(t["p256"])}</b><span>ECDSA P-256 certificate</span></div>
    <div class="kpi bad"><b>{num(t["badsuite"])}</b><span>offer suites not on the CNSA list</span></div>
    <div class="kpi"><b>{num(t["ok1"])} / {num(t["ok2"])}</b><span>meet CNSA 1.0 / 2.0</span></div>
  </div>
  <p class="meta">External, read-only scan of {window}: DNS lookups{
  " and TLS handshakes only" if WEB is None else ", TLS handshakes and one visit to each home page"}.
  The FQDN list is also in <a href="cnsa-fqdns.csv">cnsa-fqdns.csv</a>, one row per service.</p>
</section>''']

    rows = []
    for d in DOMAINS:
        s, why = STATS[d], CNSA_WHY[d]
        total = max(s["services"], 1)
        bar = (f'<div class="bar" title="{s["rsa"]} RSA-2048, {s["p256"]} ECDSA P-256">'
               f'<i class="rsa" style="width:{100 * s["rsa"] / total:.1f}%"></i>'
               f'<i class="p256" style="width:{100 * s["p256"] / total:.1f}%"></i></div>')
        tag = '<span class="tag">Requested</span>' if d in PRIMARY else ""
        rows.append(f'''<tr class="{'primary' if d in PRIMARY else ''}" style="--d:{color(d)}">
  <td class="dn{red(why)}"><a href="#{slug(d)}">{dom_dot(d)}{e(d)}</a>{why_button(d, why.values()) if why else ""}{tag}</td>{"" if WEB is None else f'<td class="small webcol">{domain_web_cell(d)}</td>'}
  <td class="n">{num(s["services"])}</td><td class="n{red(s["rsa"])}">{link_count(s["rsa"], slug(d) + "-services")}</td>
  <td class="n{red(s["p256"])}">{link_count(s["p256"], slug(d) + "-services")}</td><td>{bar}</td>
  <td class="n">{num(s["badsuite"])}</td><td class="n{red(s["legacy"])}">{num(s["legacy"])}</td>
  <td class="n"><a href="#{slug(d)}-configs">{num(s["configs"])}</a></td>
  <td class="n">{s["ok1"]} / {s["ok2"]}</td></tr>''')
    rule = [Point("bad", "Marked in red", [
        f"The domain has a {strong('certificate key that is not on the CNSA lists')}, such as RSA-2048 or ECDSA P-256, or a service "
        f"that accepts {strong('TLS 1.1 or older')}."])]
    if t["badsuite"]:
        rule.append(Point("warn", "Not marked, but does not meet CNSA", [
            f"{'Every TLS service also offers' if t['badsuite'] == t['services'] else 'Some services also offer'} "
            f"{strong('cipher suites that are not on the CNSA list')}. That alone is not marked in red, but it does not meet CNSA."]))
    if any(not STATS[d]["services"] for d in DOMAINS):
        rule.append(Point("info", "Not rated", [f"Domains with {strong('0 TLS services')} could not be rated."]))
    if UNCLASSIFIED:
        print("NOT CLASSIFIED:", *UNCLASSIFIED, sep="\n  ", file=sys.stderr)
        out.append('<section class="card"><h2>Not classified</h2><p class="lead">The scan has results that this page has no '
                   'rule for. Check them in findings.md and hosts.csv.</p><ul class="plain">'
                   + "".join(f'<li class="attn-text">{e(x)}</li>' for x in UNCLASSIFIED) + "</ul></section>")
    out.append(f'''
<section class="card">
  <h2>CNSA results by domain{why_button("CNSA results", rule, True)}</h2>
  <p class="lead">{"The requested domains come first. " if PRIMARY else ""}A configuration is a set of services with the same
  certificate key, TLS versions, cipher suites and key exchange groups; fixing one fixes all its services.</p>
  <div class="scroll"><table class="grid">
  <thead><tr><th>Domain</th>{"" if WEB is None else "<th>Technology</th>"}<th class="n">TLS services</th><th class="n">RSA-2048</th><th class="n">ECDSA P-256</th>
  <th>Key mix</th><th class="n">Offer non-CNSA suites</th><th class="n">Accept TLS 1.0/1.1</th>
  <th class="n">Configurations</th><th class="n">Meet CNSA 1.0 / 2.0</th></tr></thead>
  <tbody>{"".join(rows)}</tbody></table></div>
  <p class="legend"><span><i class="sw rsa"></i>RSA-2048</span><span><i class="sw p256"></i>ECDSA P-256</span>
  {'<span><i class="sw" style="background:var(--line)"></i>other key</span>' if t["otherkey"] else ""}</p>
</section>''')

    out.append(cnsa_list_card())

    cols = [(k, t) for k, t in COLUMNS.items() if k != "axfr" or any(per[d]["axfr"] for d in DOMAINS)]
    rows = []
    for d in DOMAINS:
        why = FINDING_WHY[d]
        cells = "".join(f'<td class="n{red(k in why)}">{link_count(len(per[d][k]), f"{slug(d)}-{k}")}</td>' for k, _ in cols)
        mail = MAIL.get(d)
        spf = e(mail[2]) if mail else "—"
        dmarc = e(mail[3]) if mail else "—"
        rows.append(f'<tr style="--d:{color(d)}"><td class="dn{red(why)}"><a href="#{slug(d)}-other">{dom_dot(d)}{e(d)}</a>'
                    f'{why_button(d, [x for v in why.values() for x in v]) if why else ""}</td>{cells}'
                    f'<td class="small{red("spf" in why)}">{spf}</td><td class="small{red("dmarc" in why)}">{dmarc}</td></tr>')
    totals = "".join(f'<td class="n"><b>{num(sum(len(per[d][k]) for d in DOMAINS))}</b></td>' for k, _ in cols)
    rule = [Point("bad", "Marked in red", [f"The domain has {strong('at least one finding')} in this table. The red cells show which."])]
    if MAIL:
        rule.append(Point("info", "Not marked", [
            f"A missing DMARC record is not marked when a {strong('parent domain')} has a policy that blocks forged mail, because "
            "the name inherits it. In that case a missing SPF record is only marked if the name receives mail."]))
    rule.append(Point("info", "Colors of each ?", [
        f"The ? next to each domain explains the reason: {strong('red')} is what to fix first, {strong('orange')} is what to check."]))
    out.append(f'''
<section class="card">
  <h2>Other DNS and TLS findings by domain{why_button("other findings", rule, True)}</h2>
  <p class="lead">Found in the same scan. Each number opens the list in the domain's tab.</p>
  <div class="scroll"><table class="grid">
  <thead><tr><th>Domain</th>{"".join(f'<th class="n">{e(t)}</th>' for _, t in cols)}<th>SPF</th><th>DMARC</th></tr></thead>
  <tbody>{"".join(rows)}<tr class="total"><td>All domains</td>{totals}<td></td><td></td></tr></tbody></table></div>
</section>''')

    used = [v for k, v in SOURCES.items() if k in USED] + sorted(USED - SOURCES.keys())
    origin = f"Names come from {', '.join(used[:-1]) + ' and ' + used[-1] if len(used) > 1 else used[0]}."
    if USED & {"ct", "wordlist", "subfinder", "previous-scan"}:
        origin += " Without zone exports, a name with no public trace can be missing."
    else:
        origin += (" No subdomain discovery was run (no certificate transparency logs, no word list), so names "
                   "outside the list are not covered.")
    if HIDDEN:
        origin += (f" The scanner also tried www.&lt;name&gt; for each requested name; the {len(HIDDEN)} that do not "
                   "exist are left out of this page.")
    limits = [
        origin,
        (f"TLS was tested on ports {e(PORTS.group(1))}, on the first address of each name." if PORTS else ""),
        "Behind Cloudflare, the certificate and suites are Cloudflare's edge settings for the zone. The server "
        "behind it cannot be reached from outside and is not rated.",
        "Only names with a completed TLS handshake are rated. The rest are listed under All names in each tab.",
        ("The technology of each host is not on this page: this scan ran without the web fingerprint, which "
         "<code>run.sh</code> includes unless it gets <code>--no-fingerprint</code>." if WEB is None else
         "The Technology columns come from one visit to each home page, without logging in. Software that hides itself is not "
         "listed, and the versions are the ones that the pages say."),
    ] + [e(n) for n in NOTES]
    out.append('<section class="card"><h2>Scope and limits</h2><ul class="plain">'
               + "".join(f"<li>{x}</li>" for x in limits if x) + "</ul></section>")
    return "".join(out)


def cnsa_list_card():
    k1 = POLICY["cnsa_1_0"]["keys"]
    keys1 = ", ".join(f"{alg} {' or '.join(str(b) for b in v['bits'])}" if alg == "RSA"
                      else f"{alg} {' '.join(v.get('curves', []))}" for alg, v in k1.items())
    keys2 = ", ".join(POLICY["cnsa_2_0"]["keys"])
    return f'''
<section class="card">
  <h2>What the CNSA list allows</h2>
  <p class="lead">From <code>policies/cnsa.yaml</code> ({e(str(yaml.safe_load((TOOL / "policies" / "cnsa.yaml").read_text())["revision"]))}).
  Chips in the domain tabs use these colors.</p>
  <div class="two">
    <div><h3>CNSA 1.0</h3><dl>
      <dt>Certificate key</dt><dd>{e(keys1)}</dd>
      <dt>TLS versions</dt><dd>{chips(sorted(V1), version_class, True)}</dd>
      <dt>Cipher suites</dt><dd>{chips(sorted(S1), suite_class)}</dd>
      <dt>Key exchange</dt><dd>{chips(sorted(G1), group_class)}</dd></dl></div>
    <div><h3>CNSA 2.0</h3><dl>
      <dt>Certificate key</dt><dd>{e(keys2)}</dd>
      <dt>TLS versions</dt><dd>{chips(sorted(V2), version_class)}</dd>
      <dt>Cipher suites</dt><dd>{chips(sorted(S2), suite_class)}</dd>
      <dt>Key exchange</dt><dd>{chips(sorted(G2), group_class)}</dd></dl></div>
  </div>
  <p class="legend">{chip("on both lists", "both")}{chip("CNSA 1.0 only", "c1")}
  {chip("post-quantum hybrid, not on the list", "pq")}{chip("not on the CNSA list", "no")}</p>
</section>'''


# ----------------------------------------------------------- domain tab
def domain_panel(d):
    s, sid = STATS[d], slug(d)
    if PRIMARY:
        tag = "Requested domain" if d in PRIMARY else "Additional domain"
    else:
        requested = [x for x in SCOPE if domain_of(x) == d]
        tag = f"{len(requested)} requested hostnames" if requested != [d] else "Requested domain"
    reg = f" · registration expires {e(REGISTRATION[d])}" if d in REGISTRATION else ""
    keys = []
    if s["rsa"]:
        keys.append(f"{plural(s['rsa'], 'uses', 'use')} RSA-2048")
    if s["p256"]:
        keys.append(f"{num(s['p256'])} ECDSA P-256")
    if s["otherkey"]:
        keys.append(other_keys(s["svc"]))
    if s["services"]:
        status = ("None meets CNSA 1.0 or 2.0." if not (s["ok1"] or s["ok2"])
                  else f"{s['ok1']} meet CNSA 1.0 and {s['ok2']} meet CNSA 2.0.")
        lead = (f"{plural(s['services'], 'TLS service')}: {', '.join(keys)}. {status} "
                f"{num(s['badsuite'])} offer cipher suites that are not on the CNSA list. "
                f"They share {plural(s['configs'], 'configuration')}.")
    else:
        lead = ("The only certificates seen in this domain belong to other organizations, so no TLS service could be rated."
                if per[d]["third"] else "No TLS service completed a handshake in this domain, so nothing could be rated.")
    out = [f'''
<div class="banner" style="--d:{color(d)}">
  <div><div class="eyebrow">{tag}{reg}</div><h2 class="dname">{e(d)}</h2><p>{lead}{"" if WEB is None else f"<br>Technology: {domain_web_cell(d)}"}</p></div>
  <div class="kpis small">
    <div class="kpi"><b>{num(s["names"])}</b><span>names found</span></div>
    <div class="kpi"><b>{num(s["addressed"])}</b><span>with an address</span></div>
    <div class="kpi"><b>{num(s["services"])}</b><span>TLS services</span></div>
    <div class="kpi{" bad" if s["rsa"] else ""}"><b>{num(s["rsa"])}</b><span>RSA-2048</span></div>
    <div class="kpi{" bad" if s["p256"] else ""}"><b>{num(s["p256"])}</b><span>ECDSA P-256</span></div>
    <div class="kpi"><b>{num(s["configs"])}</b><span>configurations</span></div>
  </div>
</div>''']

    pq = [x for x in s["svc"] if set(x["groups"]) & G2]
    if pq:
        out.append('<p class="callout">Closest to CNSA 2.0: ' + ", ".join(
            f'<code>{e(x["fqdn"])}{"" if x["port"] == "443" else ":" + e(x["port"])}</code>' for x in pq)
            + " already offers ML-KEM-1024 key exchange. Its certificate key and other suites still fail.</p>")

    if CONFIGS[d]:
        out.append(f'<h3 class="band" id="{sid}-configs">CNSA: certificate keys and cipher suites</h3>')
        out.append('<p class="legend">' + "".join(chip(t, c) for c, t in (
            ("both", "on both lists"), ("c1", "CNSA 1.0 only"), ("pq", "post-quantum hybrid"),
            ("no", "not on the CNSA list"))) + "</p>")
        out.extend(config_card(d, c) for c in CONFIGS[d])
        out.append(service_table(d))
    out.append(other_findings(d))
    out.append(names_table(d))
    return f'<section class="panel" id="panel-{sid}" data-tab="{sid}" style="--d:{color(d)}">{"".join(out)}</section>'


def config_card(d, c):
    n = len(c["members"])
    issuers = Counter(m["issuer"] for m in c["members"]).most_common()
    served = Counter(m["served"] for m in c["members"]).most_common()
    bad = sum(1 for x in c["suites"] if x not in S1)
    notes = []
    legacy = [v for v in c["versions"] if v in DEPRECATED]
    if legacy:
        notes.append(f"Accepts {' and '.join(v.replace('TLS', 'TLS ') for v in legacy)}.")
    notes.append(f"{bad} of {len(c['suites'])} cipher suites are not on the CNSA list.")
    if not set(c["groups"]) & G2:
        notes.append("No CNSA 2.0 key exchange (ML-KEM-1024).")
    members = "".join(f'<li>{e(m["fqdn"])}{"" if m["port"] == "443" else "<i>:" + e(m["port"]) + "</i>"}</li>'
                      for m in sorted(c["members"], key=lambda m: (m["fqdn"], int(m["port"]))))
    return f'''
<article class="config" id="{slug(d)}-config-{c["name"].lower()}">
  <header><span class="letter">{c["name"]}</span>
    <div><b>Configuration {c["name"]}</b> · {plural(n, "service")} · {e(version_span(c["versions"]))}
    · {e(", ".join(f"{k} ({v})" if len(served) > 1 else k for k, v in served))}</div>
    {chip(c["key"], key_class(c["key"]))}</header>
  <p class="note">{" ".join(e(x) for x in notes)}</p>
  <dl>
    <dt>TLS versions</dt><dd>{chips(sorted(c["versions"]), version_class, True)}</dd>
    <dt>Cipher suites ({len(c["suites"])})</dt><dd>{chips(c["suites"], suite_class)}</dd>
    <dt>Key exchange</dt><dd>{chips(c["groups"], group_class)}</dd>
    <dt>Issuers</dt><dd class="small">{e(" · ".join(f"{k} ({v})" for k, v in issuers))}</dd>
  </dl>
  <details><summary>Show the {plural(n, "service")}</summary><ul class="hosts">{members}</ul></details>
</article>'''


def service_table(d):
    sid = slug(d)
    rows = "".join(f'''<tr><td class="mono">{e(x["fqdn"])}</td><td class="n">{e(x["port"])}</td><td>{e(x["served"])}</td>
<td>{chip(x["key"], key_class(x["key"]))}</td><td class="small">{e(x["issuer"])}</td>
<td class="small nowrap">{e(x["expires"])}</td><td class="small nowrap">{e(version_span(x["versions"]))}</td>
<td class="n" title="{e(", ".join(x["bad_suites"]))}">{len(x["bad_suites"])} / {len(x["suites"])}</td>
<td class="n"><a href="#{sid}-config-{x["config"].lower()}">{x["config"]}</a></td></tr>'''
                   for x in sorted(STATS[d]["svc"], key=lambda x: (x["fqdn"], int(x["port"]))))
    return f'''
<details class="block" id="{sid}-services"><summary>Every FQDN with its certificate key ({plural(STATS[d]["services"], "service")})</summary>
  <div class="tools"><input type="search" placeholder="Filter by name, key, issuer…" data-filter="{sid}-svc-table">
  <span class="small muted">Hover the suites count to see the suites that are not on the CNSA list.</span></div>
  <div class="scroll"><table class="grid" id="{sid}-svc-table"><thead><tr><th>FQDN</th><th class="n">Port</th><th>Served by</th>
  <th>Key</th><th>Issuer</th><th>Expires</th><th>TLS</th><th class="n">Non-CNSA suites</th><th class="n">Config</th></tr></thead>
  <tbody>{rows}</tbody></table></div>
</details>'''


def other_findings(d):
    sid, p, out = slug(d), per[d], []

    def block(key, title, action, body, note=""):
        n = len(p[key]) if key in p else 0
        out.append(f'''<div class="finding" id="{sid}-{key}"><h4>{e(title)} <span class="count">{num(n)}</span></h4>
<p class="action"><b>Action:</b> {action}</p>{body}{f'<p class="note">{note}</p>' if note else ""}</div>''')

    def names(items):
        return '<ul class="hosts">' + "".join(f"<li>{e(x)}</li>" for x in sorted(items)) + "</ul>"

    if p["third"]:
        rows = "".join(f'<tr><td class="mono">{e(h)}</td><td class="mono">{e(a)}</td><td class="mono">{e(i)}</td>'
                       f'<td class="small nowrap">{e(v)}</td></tr>' for h, a, i, v in p["third"])
        vertex = [(h, m.group(1)) for h, _, i, _ in p["third"]
                  for m in [re.search(r"-(\d+)\.vdb\.vertexai\.goog", i)] if m]
        note = " ".join(f"<code>{e(h)}</code> answers with a Google Vertex AI endpoint of project {e(n)}; "
                        "check that the project is not yours before deleting." for h, n in vertex)
        block("third", "Hosts that answer with another organization's certificate",
              "check in the provider's console whether the address is still yours. If it is not, delete the DNS "
              "record or point it to an address you hold. Whoever holds it now can publish content under your name.",
              f'<div class="scroll"><table class="grid"><thead><tr><th>Hostname</th><th>Address</th>'
              f'<th>Certificate issued to</th><th>Valid until</th></tr></thead><tbody>{rows}</tbody></table></div>', note)
    if p["aliases"]:
        rows = "".join(f'<tr><td class="mono">{e(h)}</td><td class="mono small">{e(HOST.get(h, {}).get("alias", ""))}</td></tr>'
                       for h in sorted(p["aliases"]))
        block("aliases", "Broken aliases",
              "delete them or point them to a working service. If somebody else can register the target, they "
              "take over the hostname.",
              f'<details><summary>Show the {plural(len(p["aliases"]), "alias", "aliases")} and their targets</summary>'
              f'<div class="scroll"><table class="grid"><thead><tr><th>Hostname</th><th>Points to</th></tr></thead>'
              f'<tbody>{rows}</tbody></table></div></details>')
    if p["fixed"]:
        block("fixed", "Fixed addresses without a TLS service",
              "look up each address in its provider's console and delete the record if the address is no longer "
              "reserved. If it was released, another customer of the provider can get it.", names(p["fixed"]))
    if p["expiring"]:
        rows = "".join(f'<tr><td class="mono">{e(h)}</td><td class="small nowrap">{e(v)}</td><td>{e(i)}</td></tr>'
                       for h, v, i in p["expiring"])
        notes = []
        if any(i == "Amazon" for _, _, i in p["expiring"]):
            notes.append("The Amazon certificates should have been renewed by now. Check their DNS validation "
                         "records in AWS Certificate Manager.")
        block("expiring", "Certificates expired or about to expire",
              "check the renewal and the deployment of these certificates. Automatic renewals normally happen well "
              "before the last 15 days.",
              f'<div class="scroll"><table class="grid"><thead><tr><th>Hostname</th><th>Valid until</th><th>Issuer</th>'
              f'</tr></thead><tbody>{rows}</tbody></table></div>', " ".join(notes))
    if p["mismatch"]:
        block("mismatch", "Certificates that do not cover their hostname",
              "reissue the certificate with the hostname, or remove the name. Browsers show a warning.",
              names(p["mismatch"]))
    if p["handshake"]:
        rows = "".join(f'<tr><td class="mono">{e(h)}</td><td class="mono small">{e(a)}</td></tr>' for h, a in p["handshake"])
        block("handshake", "Aliases whose TLS handshake fails",
              "check that the service they point to is still yours and in use. If it is not, delete the alias.",
              f'<div class="scroll"><table class="grid"><thead><tr><th>Hostname</th><th>Points to</th></tr></thead>'
              f'<tbody>{rows}</tbody></table></div>')
    if p["axfr"]:
        rows = "".join(f'<tr><td class="mono">{e(z)}</td><td class="mono">{e(s)}</td><td class="mono">{e(a)}</td>'
                       f'<td class="n">{e(n)}</td></tr>' for z, s, a, n in p["axfr"])
        block("axfr", "Name servers that give away the whole zone",
              "allow zone transfers only to your secondary servers, by address or with a TSIG key.",
              f'<div class="scroll"><table class="grid"><thead><tr><th>Zone</th><th>Name server</th><th>Address</th>'
              f'<th class="n">Names received</th></tr></thead><tbody>{rows}</tbody></table></div>')
    legacy = [x for x in STATS[d]["svc"] if x["legacy"]]
    if legacy:
        p["legacy"] = legacy
        notes = []
        cf = sum(1 for x in legacy if x["edge"])
        if cf:
            notes.append(f"{cf} are on Cloudflare: set the minimum TLS version to 1.2 in the zone.")
        block("legacy", "Services that accept TLS 1.1 or older",
              "require TLS 1.2 or newer. Hosts that share a load balancer policy are fixed together.",
              f'<details><summary>Show the {plural(len(legacy), "service")}</summary>'
              + names(f'{x["fqdn"]}{"" if x["port"] == "443" else ":" + x["port"]}' for x in legacy)
              + "</details>", " ".join(notes))
    if p["private"]:
        block("private", "Private addresses in public DNS", "move these records to internal DNS.",
              '<ul class="hosts">' + "".join(f"<li>{e(h)} <i>{e(ip)}</i></li>" for h, ip in p["private"]) + "</ul>")
    mail = MAIL.get(d)
    if mail:
        out.append(f'''<div class="finding" id="{sid}-mail"><h4>Mail and domain records</h4>
<dl class="kv"><dt>Receives mail</dt><dd>{e(mail[1])}</dd><dt>SPF</dt><dd>{e(mail[2])}</dd>
<dt>DMARC policy</dt><dd>{e(mail[3])}</dd><dt>CAA</dt><dd>{e(mail[4])}</dd>
{f"<dt>Registration expires</dt><dd>{e(REGISTRATION[d])}</dd>" if d in REGISTRATION else ""}</dl>
<p class="action"><b>Action:</b> fix broken SPF records first. If the domain sends no mail, publish
<code>v=spf1 -all</code> and a DMARC policy of <code>reject</code> so nobody can send in its name.</p>
{f'<p class="note">{e(MAIL_NOTES[d])}</p>' if d in MAIL_NOTES else ""}</div>''')
    if not out:
        out.append('<p class="muted">No other findings in this domain.</p>')
    return f'<h3 class="band" id="{sid}-other">Other DNS and TLS findings</h3>' + "".join(out)


STATE_CLASS = {"live, TLS": "st-live", "broken alias": "st-bad", "address used by another organization": "st-bad",
               "private address": "st-warn", "live, TLS handshake fails": "st-warn"}


def names_table(d):
    sid, rows = slug(d), BY_DOMAIN.get(d, [])
    counts = Counter(r["state"] for r in rows).most_common()
    body = "".join(f'''<tr><td class="mono">{e(r["hostname"])}</td>
<td class="statecol"><span class="state {STATE_CLASS.get(r["state"], "st-muted")}">{e(r["state"])}</span></td>
<td class="mono small">{e(r["addresses"])}</td><td class="mono small">{e(r["alias"])}</td>
<td class="small">{e(" ".join(dict.fromkeys(x for x in (r["hosting"], r["cdn"]) if x)))}</td>{"" if WEB is None else
f'<td class="small webcol">{web_cell(r)}</td>'}<td class="small">{e(r["tls_ports"])}</td>
<td class="small nowrap">{e(r["key"])}</td><td class="small nowrap">{e(r["expires"])}</td></tr>''' for r in rows)
    summary = " · ".join(f"{e(k)} {v}" for k, v in counts)
    return f'''
<h3 class="band" id="{sid}-names">All names</h3>
<details class="block"><summary>Every name found under {e(d)} ({num(len(rows))})</summary>
  <p class="small muted">{summary}</p>
  <div class="tools"><input type="search" placeholder="Filter by name, state, {"address" if WEB is None else "software"}…" data-filter="{sid}-names-table"></div>
  <div class="scroll"><table class="grid" id="{sid}-names-table"><thead><tr><th>Hostname</th><th>State</th><th>Addresses</th>
  <th>Alias</th><th>Hosting</th>{"" if WEB is None else "<th>Technology</th>"}<th>TLS ports</th><th>Key</th><th>Expires</th></tr></thead><tbody>{body}</tbody></table></div>
</details>'''


# ------------------------------------------------------------------ page
CSS = """
:root{--ink:#22262b;--muted:#5d6673;--line:#dde1e6;--page:#f3f4f6;--panel:#fff;--head:#2a2e35;--head-ink:#eef0f2;
--bad:#a9493d;--bad-bg:#f6e3df;--c1:#8a6a1f;--c1-bg:#f4ecd8;--ok:#3f7550;--ok-bg:#e1eee5;--pq:#4d6886;--pq-bg:#e2e9f2;
--rsa:#7d6a9b;--p256:#4e8790;--link:#40597a}
@media (prefers-color-scheme:dark){:root{--ink:#e4e7eb;--muted:#a3abb6;--line:#373d46;--page:#15171b;--panel:#1e2126;
--head:#0e1013;--bad:#e09a8f;--bad-bg:#3c2522;--c1:#d9bd77;--c1-bg:#3a321f;--ok:#8fc6a0;--ok-bg:#1f3427;
--pq:#9cb6d6;--pq-bg:#22303f;--link:#9db7d8}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:var(--page)}
a{color:var(--link)} code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
header.top{background:var(--head);color:var(--head-ink);padding:22px 28px 16px}
header.top h1{margin:0;font-size:22px;font-weight:650;letter-spacing:.2px}
header.top p{margin:4px 0 0;color:#b9c0c9;font-size:13.5px}
nav.tabs{position:sticky;top:0;z-index:5;display:flex;gap:6px;flex-wrap:wrap;padding:10px 28px;
background:color-mix(in srgb,var(--head) 8%,var(--page));border-bottom:1px solid var(--line)}
nav.tabs a{display:inline-flex;align-items:center;gap:7px;padding:6px 12px;border-radius:7px;text-decoration:none;
color:var(--ink);font-size:14px;border:1px solid var(--line);background:var(--panel);
border-top:3px solid var(--d,var(--muted))}
nav.tabs a.active{background:color-mix(in srgb,var(--d,var(--head)) 16%,var(--panel));border-color:var(--d,var(--head));font-weight:600}
nav.tabs a .tag{margin:0}
nav.tabs .sep{width:1px;background:var(--line);margin:2px 4px}
main{max-width:1240px;margin:0 auto;padding:22px 28px 60px}
.js .panel[hidden]{display:none}
.panel [id]{scroll-margin-top:70px}
td.dn{white-space:nowrap}
.panel{margin-bottom:40px}
.hero,.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:20px 22px;margin-bottom:18px}
.hero{background:color-mix(in srgb,#4a6a8c 7%,var(--panel))}
.ask{border-left:4px solid var(--muted);padding:2px 0 2px 14px;margin-bottom:14px}
.eyebrow{font-size:12.5px;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);font-weight:600}
.answer{font-size:17px;font-weight:550;margin:10px 0 14px}
.meta,.lead{color:var(--muted);font-size:13.5px}
.card h2{margin:-20px -22px 14px;padding:11px 22px;font-size:16px;border-radius:12px 12px 0 0;
background:color-mix(in srgb,#5d6673 12%,var(--panel));border-bottom:1px solid var(--line)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}
.kpis.small{grid-template-columns:repeat(auto-fit,minmax(118px,1fr))}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.kpi b{display:block;font-size:24px;line-height:1.2}
.kpi span{font-size:13px;color:var(--muted)}
.kpi.bad b{color:var(--bad)}
.scroll{overflow-x:auto}
table.grid{border-collapse:collapse;width:100%;font-size:14px}
.grid th{text-align:left;font-size:13px;color:var(--muted);font-weight:600;padding:7px 9px;border-bottom:2px solid var(--line);
background:color-mix(in srgb,#5d6673 6%,var(--panel));position:sticky;top:0}
.grid td{padding:6px 9px;border-bottom:1px solid var(--line);vertical-align:top}
.grid tbody tr:hover{background:color-mix(in srgb,var(--d,#5d6673) 6%,var(--panel))}
.grid .n{text-align:right;font-variant-numeric:tabular-nums}
.grid tr.primary td{background:color-mix(in srgb,var(--d) 8%,var(--panel))}
.grid tr.total td{font-weight:600;border-top:2px solid var(--line)}
td.dn a{text-decoration:none;color:var(--ink);font-weight:600;display:inline-flex;align-items:center;gap:8px}
.dot{width:11px;height:11px;border-radius:50%;background:var(--d);display:inline-block;flex:none}
.tag{font-size:11.5px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;margin-left:8px;padding:1px 7px;
border-radius:20px;background:color-mix(in srgb,var(--d,#5d6673) 18%,var(--panel));color:var(--ink)}
.bar{display:flex;width:140px;height:10px;border-radius:5px;overflow:hidden;background:var(--line)}
.bar i,.sw{display:block;height:100%}.bar .rsa,.sw.rsa{background:var(--rsa)}.bar .p256,.sw.p256{background:var(--p256)}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;font-size:13px;color:var(--muted)}
.legend .sw{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
.chip{display:inline-block;font:12.5px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;padding:2px 8px;margin:2px 4px 2px 0;
border-radius:6px;border:1px solid transparent}
.chip.both{background:var(--ok-bg);color:var(--ok);border-color:color-mix(in srgb,var(--ok) 30%,transparent)}
.chip.c1{background:var(--c1-bg);color:var(--c1);border-color:color-mix(in srgb,var(--c1) 30%,transparent)}
.chip.pq{background:var(--pq-bg);color:var(--pq);border-color:color-mix(in srgb,var(--pq) 30%,transparent)}
.chip.no{background:var(--bad-bg);color:var(--bad);border-color:color-mix(in srgb,var(--bad) 30%,transparent)}
.two{display:grid;grid-template-columns:1fr 1fr;gap:20px}
.two h3{margin:0 0 6px;font-size:15px}
dl{display:grid;grid-template-columns:150px 1fr;gap:6px 12px;margin:8px 0}
dt{color:var(--muted);font-size:13px;padding-top:3px}dd{margin:0}
.banner{display:grid;grid-template-columns:1.1fr 1fr;gap:20px;align-items:center;padding:20px 22px;border-radius:12px;
margin-bottom:18px;background:color-mix(in srgb,var(--d) 13%,var(--panel));border:1px solid color-mix(in srgb,var(--d) 35%,var(--line));
border-left:7px solid var(--d)}
.banner .dname{margin:2px 0 6px;font-size:28px;color:color-mix(in srgb,var(--d) 75%,var(--ink))}
.banner p{margin:0;font-size:15px}
h3.band{margin:26px 0 12px;padding:9px 14px;border-radius:9px;font-size:16px;
background:color-mix(in srgb,var(--d) 14%,var(--panel));border-left:5px solid var(--d)}
.config{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--d);border-radius:10px;
padding:12px 16px;margin-bottom:12px}
.config header{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
.config header div{flex:1;min-width:240px}
.letter{width:30px;height:30px;border-radius:8px;display:grid;place-items:center;font-weight:700;
background:color-mix(in srgb,var(--d) 20%,var(--panel));color:color-mix(in srgb,var(--d) 70%,var(--ink))}
.note{font-size:13.5px;color:var(--muted);margin:8px 0}
.callout{background:var(--pq-bg);border:1px solid color-mix(in srgb,var(--pq) 30%,transparent);padding:10px 14px;border-radius:9px;font-size:14px}
details summary{cursor:pointer;color:var(--link);font-size:14px;padding:4px 0}
details.block{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:8px 16px;margin:12px 0}
details.block>summary{font-weight:600;color:var(--ink)}
ul.hosts{columns:3 260px;gap:20px;margin:8px 0;padding:0;list-style:none;font:13px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
ul.hosts li{break-inside:avoid}ul.hosts i{color:var(--muted);font-style:normal}
.tools{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:8px 0}
.tools input{font:14px system-ui,sans-serif;padding:6px 10px;border:1px solid var(--line);border-radius:7px;min-width:280px;
background:var(--page);color:var(--ink)}
.finding{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 16px;margin-bottom:12px}
.finding h4{margin:0 0 6px;font-size:15px;display:flex;align-items:center;gap:10px}
.count{font-size:13px;padding:1px 9px;border-radius:20px;background:color-mix(in srgb,var(--d) 18%,var(--panel))}
.action{font-size:14px;margin:4px 0 8px}
dl.kv{grid-template-columns:170px 1fr}
.statecol{min-width:164px}.state{display:inline-block;font-size:12.5px;line-height:1.35;padding:2px 8px;border-radius:11px;background:color-mix(in srgb,#5d6673 12%,var(--panel))}
.st-live{background:var(--ok-bg);color:var(--ok)}.st-bad{background:var(--bad-bg);color:var(--bad)}
.st-warn{background:var(--c1-bg);color:var(--c1)}.st-muted{color:var(--muted)}
ul.plain{margin:0;padding-left:18px}ul.plain li{margin:4px 0;font-size:14px}
.small{font-size:13px}.muted{color:var(--muted)}.nowrap{white-space:nowrap}
footer{color:var(--muted);font-size:13px;text-align:center;padding:10px 0 30px}
@media (max-width:820px){.banner,.two{grid-template-columns:1fr}main,nav.tabs,header.top{padding-left:14px;padding-right:14px}
dl{grid-template-columns:1fr}nav.tabs{flex-wrap:nowrap;overflow-x:auto}nav.tabs a{flex:none}
.chip{max-width:100%;overflow-wrap:anywhere}}
@media print{nav.tabs{display:none}.js .panel[hidden]{display:block}details{display:block}}
td.dn.attn>a,td.n.attn,td.n.attn a,td.small.attn,.attn-text{color:var(--alert);font-weight:600}
.grid tr td.attn{background:color-mix(in srgb,var(--alert) 8%,var(--panel))}
.why{width:18px;height:18px;padding:0;margin-left:7px;border-radius:50%;border:1px solid var(--alert);background:var(--panel);color:var(--alert);
font:700 11px/1 system-ui,sans-serif;cursor:pointer;vertical-align:1px}
.why.rule{border-color:var(--muted);color:var(--muted)}
.why:hover,.why:focus-visible{background:var(--alert);color:var(--panel)}
.why.rule:hover,.why.rule:focus-visible{background:var(--muted)}
td.webcol{min-width:155px}.web{font:inherit;text-align:left;padding:0;border:0;background:none;color:var(--link);cursor:pointer;text-decoration:underline dotted;
text-underline-offset:3px}.web b{color:var(--muted);font-weight:600;white-space:nowrap}
#why{box-sizing:border-box;width:fit-content;min-width:min(420px,92vw);max-width:min(860px,92vw);max-height:88vh;padding:0;overflow:hidden;
border:1px solid var(--line);border-radius:12px;background:var(--panel);color:var(--ink);box-shadow:0 12px 48px rgba(0,0,0,.3);
font-size:14.5px;line-height:1.5;overflow-wrap:anywhere}
#why[open]{display:flex;flex-direction:column}#why::backdrop{background:rgba(10,12,16,.45)}
#why.peek{position:fixed;inset:auto;margin:0;z-index:20;width:max-content;min-width:0;font-size:13.5px;line-height:1.45}
#why header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:10px 12px 10px 20px;font-size:16px;
background:var(--head);color:var(--head-ink)}
#why.peek header{padding:7px 14px;font-size:14px}#why.peek header button{display:none}
#why header button{flex:none;width:32px;height:32px;border:0;border-radius:8px;background:none;color:inherit;font:22px/1 system-ui,sans-serif;cursor:pointer}
#why header button:hover{background:rgba(255,255,255,.16)}
#why .body{padding:12px;overflow-y:auto;overscroll-behavior:contain;outline:0}#why.peek .body{padding:9px}
.pt{--lv:var(--pq);padding:8px 13px 9px;border-left:5px solid var(--lv);border-radius:7px;background:color-mix(in srgb,var(--lv) 9%,var(--panel))}
.pt+.pt{margin-top:8px}.pt.bad{--lv:var(--alert)}.pt.warn{--lv:var(--warn)}
.pt h4,.pt b{color:color-mix(in srgb,var(--lv) 85%,var(--ink))}.pt h4{margin:0 0 2px;font-size:1em}.pt p{margin:4px 0 0}
.pt ul{margin:0;padding-left:17px}.pt li{margin:3px 0}.pt li:only-child{margin-left:-17px;list-style:none}
.pt code{padding:0 4px;border-radius:4px;font-size:.93em;background:color-mix(in srgb,var(--ink) 9%,transparent)}
.pt .risk{color:var(--muted)}.pt .fix,.pt .fix b{color:color-mix(in srgb,var(--ok) 85%,var(--ink))}.pt .fix::before{content:"Action: ";font-weight:700}
:root{--alert:#c62828;--warn:#b85c00}@media (prefers-color-scheme:dark){:root{--alert:#ff8a80;--warn:#ffb74d}}
"""

JS = """
document.documentElement.classList.add('js');
const panels=[...document.querySelectorAll('.panel')], tabs=[...document.querySelectorAll('nav.tabs a')];
function show(id){
  const tab=id&&document.querySelector('.panel[data-tab="'+CSS.escape(id)+'"]');
  const target=!tab&&id&&document.getElementById(id);
  const panel=tab||(target&&target.closest('.panel'))||panels[0];
  panels.forEach(p=>p.hidden=p!==panel);
  tabs.forEach(t=>t.classList.toggle('active',t.getAttribute('href')==='#'+panel.dataset.tab));
  if(target){let n=target;while(n){if(n.tagName==='DETAILS')n.open=true;n=n.parentElement}
    target.scrollIntoView({block:'start'})}
  else window.scrollTo(0,0);
}
addEventListener('hashchange',()=>show(decodeURIComponent(location.hash.slice(1))));
show(decodeURIComponent(location.hash.slice(1)));
document.querySelectorAll('input[data-filter]').forEach(i=>i.addEventListener('input',()=>{
  const q=i.value.trim().toLowerCase();
  const text=r=>[r.textContent,...[...r.querySelectorAll('[data-why]')].map(b=>b.dataset.why)].join(' ').toLowerCase();
  document.querySelectorAll('#'+i.dataset.filter+' tbody tr').forEach(r=>r.hidden=q&&!text(r).includes(q));
}));
// The mouse on a "?" shows the reasons next to it. A click, also on the Technology columns, opens them in a large window.
// Both fit the screen and scroll when the text is long.
const why=document.body.appendChild(Object.assign(document.createElement('dialog'),{id:'why'}));
why.setAttribute('aria-labelledby','why-title');
why.innerHTML='<header><b id="why-title"></b><button type="button" aria-label="Close">×</button></header><div class="body" tabindex="0" autofocus></div>';
const whyBody=why.querySelector('.body');
let whyTimer,whyAt;
function fillWhy(b){
  const colored=b.querySelector('template');let content;
  if(colored)content=colored.content.cloneNode(true);
  else{  // plain lines "CMS: WordPress": the part before the colon is the label
    content=Object.assign(document.createElement('section'),{className:'pt'});
    const list=content.appendChild(document.createElement('ul'));
    b.dataset.why.split('\\n').forEach(x=>{
      const li=list.appendChild(document.createElement('li')),at=x.indexOf(': ')+1;
      if(at)li.appendChild(document.createElement('b')).textContent=x.slice(0,at);
      li.append(x.slice(at));
    });
  }
  why.querySelector('b').textContent=b.dataset.title;whyBody.replaceChildren(content);whyBody.scrollTop=0;
}
function hideWhy(){
  clearTimeout(whyTimer);
  if(why.classList.contains('peek')){why.removeAttribute('open');why.className='';why.style.cssText=''}
}
function hideWhySoon(){clearTimeout(whyTimer);whyTimer=setTimeout(hideWhy,300)}  // time to move the mouse into the box
function peekWhy(b){
  if(why.open&&!why.classList.contains('peek'))return;
  hideWhy();fillWhy(b);whyAt=[b,b.getBoundingClientRect().top];why.className='peek';why.setAttribute('open','');  // show() would take the focus
  const edge=12,r=b.getBoundingClientRect(),cell=(b.closest('td')||b).getBoundingClientRect(),room=innerWidth-cell.right-8-edge;
  let left=cell.right+8,top=r.top-12,high=innerHeight-2*edge;  // beside the column, so the other "?" stay in reach
  why.style.maxWidth=Math.min(560,room<340?innerWidth-2*edge:room)+'px';
  if(room<340){  // narrow screen: under or over the "?", where there is more space
    const under=innerHeight-r.bottom-8-edge,over=r.top-8-edge,below=why.offsetHeight<=under||under>=over;
    high=below?under:over;left=r.left-14;top=below?r.bottom+8:r.top-8-Math.min(high,why.offsetHeight);
  }
  why.style.maxHeight=high+'px';
  why.style.left=Math.max(edge,Math.min(left,innerWidth-why.offsetWidth-edge))+'px';
  why.style.top=Math.max(edge,Math.min(top,innerHeight-why.offsetHeight-edge))+'px';
}
document.querySelectorAll('[data-why]').forEach(b=>b.addEventListener('click',()=>{hideWhy();fillWhy(b);why.showModal()}));
document.querySelectorAll('.why').forEach(b=>{
  b.addEventListener('pointerenter',ev=>{if(ev.pointerType==='mouse')peekWhy(b)});b.addEventListener('pointerleave',hideWhySoon);
});
why.addEventListener('pointerenter',()=>clearTimeout(whyTimer));why.addEventListener('pointerleave',hideWhySoon);
why.addEventListener('click',ev=>{if(ev.target===why||ev.target.closest('button'))why.close()});
addEventListener('keydown',ev=>{if(ev.key==='Escape')hideWhy()});
addEventListener('scroll',()=>{if(whyAt&&Math.abs(whyAt[0].getBoundingClientRect().top-whyAt[1])>2)hideWhy()},true);
"""


def page():
    window = f"{WINDOW.group(1)}, {WINDOW.group(2)}–{WINDOW.group(3)} UTC" if WINDOW else ""
    tabs = ['<a href="#overview" style="--d:#5d6673">Overview</a>']
    for i, d in enumerate(DOMAINS):
        if i == len([x for x in PRIMARY if x in DOMAINS]):
            tabs.append('<span class="sep"></span>')
        tabs.append(f'<a href="#{slug(d)}" style="--d:{color(d)}">{dom_dot(d)}{e(d)}</a>')
    panels = [f'<section class="panel" id="panel-overview" data-tab="overview">{overview()}</section>'] + [domain_panel(d) for d in DOMAINS]
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(ARGS.title)} · {e(WINDOW.group(1) if WINDOW else "")}</title>
<style>{CSS}</style></head><body>
<header class="top"><h1>{e(ARGS.title)}</h1>
<p>{e(window)} · {plural(len(DOMAINS), "domain")} · {num(TOTAL["names"])} names · {num(TOTAL["services"])} TLS services
· source scan <code>{e(SCAN.name)}</code></p></header>
<nav class="tabs">{"".join(tabs)}</nav>
<main>{"".join(panels)}</main>
<footer>Built from <code>{e(str(SCAN.relative_to(REPO)) if SCAN.is_relative_to(REPO) else str(SCAN))}</code>
by <code>summary_builder.py</code>.</footer>
<script>{JS}</script></body></html>
"""


def write_csv(path):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "fqdn", "port", "served_by", "certificate_key", "issuer", "expires", "tls_versions",
                    "cipher_suites_not_on_cnsa_list", "key_exchange_not_on_cnsa_list", "cnsa_1_0", "cnsa_2_0",
                    "configuration"])
        for d in DOMAINS:
            for x in sorted(STATS[d]["svc"], key=lambda x: (x["fqdn"], int(x["port"]))):
                w.writerow([d, x["fqdn"], x["port"], x["served"], x["key"], x["issuer"], x["expires"],
                            " ".join(x["versions"]), " ".join(x["bad_suites"]), " ".join(x["bad_groups"]),
                            x["cnsa1"], x["cnsa2"], x["config"]])


def main():
    unknown = [s["fqdn"] for s in SERVICES if s["domain"] not in DOMAINS]
    if unknown:
        sys.exit(f"services outside domains.txt: {unknown[:5]}")
    ARGS.out.mkdir(parents=True, exist_ok=True)
    (ARGS.out / "index.html").write_text(page(), encoding="utf-8")
    write_csv(ARGS.out / "cnsa-fqdns.csv")
    print(f"wrote {ARGS.out / 'index.html'} and cnsa-fqdns.csv: {TOTAL['services']} services, "
          f"{sum(len(c) for c in CONFIGS.values())} configurations")


if __name__ == "__main__":
    main()
