"""Second opinion on a finished dashboard: Codex CLI and Claude CLI compare it with the evidence of the scan.

Both use the subscription login of their CLI, never an API key. They work on a copy, so the report cannot change.
"""
import csv
import html
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unicodedata
from collections import Counter, namedtuple
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

from dns_tool.imports import load_domains

HERE = Path(__file__).resolve().parent
POLICY = HERE.parent / "policies" / "cnsa.yaml"
SCHEMA = json.loads((HERE / "schema.json").read_text(encoding="utf-8"))
SEVERITY = ("high", "medium", "low")
CHECKS = SCHEMA["properties"]["checks"]["items"]["properties"]["id"]["enum"]
CODEX_MODEL = os.environ.get("AI_VALIDATION_CODEX_MODEL", "gpt-6.3-astra")
CLAUDE_MODEL = os.environ.get("AI_VALIDATION_CLAUDE_MODEL", "claude-opus-5-5")
EFFORT = os.environ.get("AI_VALIDATION_EFFORT", "medium")
RUNNING = "AI_VALIDATION_RUNNING"  # set for the reviewers; run.sh refuses to start when it is there
# Keys, tokens and endpoints that would bill an API account or send the data somewhere else.
PAID = re.compile(r"(OPENAI|CODEX|AZURE_OPENAI|ANTHROPIC)_.*(KEY|TOKEN|URL)|CLAUDE_CODE_USE_\w+")
SESSION = ("CLAUDECODE", "CLAUDE_EFFORT", "CLAUDE_CODE_EFFORT_LEVEL")  # left by a Claude session around this one
NEEDED = ("findings.md", "hosts.csv", "inventory.csv")
RAW = ("certs.json", "tls.json", "dns.json", "third-party-addresses.json", "web.json")
SERVICE = ("fqdn", "zone", "layer", "port", "provider", "issuer", "key_algorithm", "key_size", "curve", "not_before",
           "expiration_date", "dns_names", "tls_version", "cipher_suites", "key_exchange", "cnsa_1_0", "cnsa_2_0")
QUIET = {"live, TLS", "no longer exists", "exists, no address", "no DNS answer", "certificate wildcard"}


class NotCompleted(Exception):
    """The validation could not be done. The text says why, for the person who runs the script."""


# --------------------------------------------------------------- what the reviewers read
def plain(fragment):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", fragment))).strip()


def overview_table(page, title):
    start = page.index("<h2>" + title)
    body = page[start:page.index("</table>", start)]
    head = [plain(x) for x in re.findall(r"<th[^>]*>(.*?)</th>", body, re.S)]
    rows = []
    for row in re.findall(r"<tr[ >].*?</tr>", body, re.S):
        cells = re.findall(r'<td(?: class="([^"]*)")?[^>]*>(.*?)</td>', row, re.S)
        if cells:
            why = re.search(r'data-why="([^"]*)"', row)
            rows.append({"cells": dict(zip(head, (plain(re.sub(r"<button.*?</button>", "", c, flags=re.S)) for _, c in cells))),
                         "red_cells": [h for h, (css, _) in zip(head, cells) if "attn" in css.split()],
                         "reasons": html.unescape(why[1]).split("\n") if why else []})
    return rows


def report_data(page):
    """The text of the dashboard, without the markup."""
    try:
        overview = page[page.index('data-tab="overview"'):page.index("<h2>CNSA results by domain")]
        data = {"header": plain(re.search(r'<header class="top">(.*?)</header>', page, re.S)[1]),
                "summary": plain(re.search(r'<p class="answer">(.*?)</p>', overview, re.S)[1]),
                "key_figures": [plain(x) for x in re.findall(r'<div class="kpi[^"]*">(.*?)</div>', overview, re.S)],
                "not_classified": [plain(x) for x in re.findall(r'<li class="attn-text">(.*?)</li>', overview, re.S)],
                "cnsa_results_by_domain": overview_table(page, "CNSA results by domain"),
                "other_findings_by_domain": overview_table(page, "Other DNS and TLS findings by domain"), "tabs": {}}
        for panel in re.split(r'<section class="panel"', page)[2:]:
            found = []
            for block in re.findall(r'<div class="finding".*?(?=<div class="finding"|<h3 class="band")', panel, re.S):
                items = re.findall(r"<tr>(?=<td)(.*?)</tr>|<li>(.*?)</li>|(<dt>.*?</dd>)", block, re.S)
                action = re.search(r'<p class="action">(.*?)</p>', block, re.S)
                found.append({"title": plain(re.search(r"<h4>(.*?)</h4>", block, re.S)[1]),
                              "action": plain(action[1]) if action else "",
                              "items": [" | ".join(filter(None, map(plain, re.split(r"</td>|</dt>", "".join(x))))) for x in items]})
            data["tabs"][plain(re.search(r'<h2 class="dname">(.*?)</h2>', panel, re.S)[1])] = {
                "summary": plain(re.search(r'<h2 class="dname">.*?<p>(.*?)</p>', panel, re.S)[1]), "findings": found}
    except (ValueError, TypeError) as exc:
        raise NotCompleted("index.html does not have the expected structure") from exc
    return data


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def evidence_data(hosts, services, domains):
    """Counts and names that deserve a look for each domain. It does not use the code of the report on purpose."""
    versions = yaml.safe_load(POLICY.read_text(encoding="utf-8"))["profiles"]["cnsa_1_0"]["versions"].values()
    allowed = {suite for version in versions for suite in version["suites"]}

    def owner(name):
        return max((d for d in domains if name == d or name.endswith("." + d)), key=len, default="outside the scope")

    out = {}
    for domain in [*domains, "outside the scope"]:
        names = [r for r in hosts if owner(r["hostname"].lower().removeprefix("*.")) == domain]
        tls = [r for r in services if owner(r["fqdn"].lower()) == domain]
        if domain in domains or names or tls:
            out[domain] = {
                "names": len(names), "states": Counter(r["state"] for r in names), "tls_services": len(tls),
                "certificate_keys": Counter(f"{r['key_algorithm']} {r['curve'] or r['key_size']}" for r in tls),
                "accept_tls_1_1_or_older": [f"{r['fqdn']}:{r['port']}" for r in tls
                                            if re.search(r"SSL|TLS1\.[01]\b", r["tls_version"])],
                "offer_suites_outside_cnsa": sum(bool(set(r["cipher_suites"].split(" | ")) - allowed - {""}) for r in tls),
                "names_not_in_a_quiet_state": [{k: r[k] for k in ("hostname", "state", "addresses", "alias", "hosting")}
                                               for r in names if r["state"] not in QUIET]}
    return out


def prepare(scan, report, domains, folder):
    """Copy the report and its evidence to the folder that the reviewers can read."""
    missing = [str(p) for p in [report / "index.html", domains, *(scan / n for n in NEEDED)] if not p.is_file()]
    if missing:
        raise NotCompleted("missing files: " + ", ".join(missing))
    page = (report / "index.html").read_text(encoding="utf-8")
    services = [r for r in read_csv(scan / "inventory.csv") if r["key_algorithm"]]
    scope = list(load_domains(domains))
    for source in [report / "index.html", scan / "findings.md", scan / "hosts.csv", *(scan / n for n in RAW)]:
        if source.is_file():
            shutil.copyfile(source, folder / source.name)
    shutil.copyfile(POLICY, folder / "cnsa.yaml")
    (folder / "scope.txt").write_text("\n".join(scope) + "\n", encoding="utf-8")
    with (folder / "services.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, SERVICE, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(services)
    for name, data in (("report.json", report_data(page)),
                       ("evidence.json", evidence_data(read_csv(scan / "hosts.csv"), services, scope))):
        (folder / name).write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


# --------------------------------------------------------------- the two command lines
_children = set()
_lock = threading.Lock()


def stop_reviewers():
    with _lock:
        for child in _children:
            try:
                os.killpg(child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass


def environment():
    kept = {k: v for k, v in os.environ.items() if not PAID.fullmatch(k) and k not in SESSION}
    if "CLAUDE_CODE_OAUTH_TOKEN" in os.environ:  # the subscription token of `claude setup-token`
        kept["CLAUDE_CODE_OAUTH_TOKEN"] = os.environ["CLAUDE_CODE_OAUTH_TOKEN"]
    return {**kept, RUNNING: "1"}


def run(command, timeout, folder=None, text=""):
    """Run a CLI without a terminal and without API keys. On timeout, stop it with everything it started."""
    if not shutil.which(command[0]):
        raise NotCompleted(f"the {command[0]} command is not installed or not in PATH")
    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                             encoding="utf-8", errors="replace", cwd=folder, env=environment(), start_new_session=True)
    with _lock:
        _children.add(child)
    try:
        out, err = child.communicate(text, timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(child.pid, signal.SIGKILL)
        child.communicate()
        raise NotCompleted(f"no answer after {timeout} seconds (AI_VALIDATION_TIMEOUT changes the limit)") from None
    finally:
        with _lock:
            _children.discard(child)
    return child.returncode, out, err


def failure(message, login):
    """Turn the error of a CLI into one line that says what to do."""
    text = clean(message)[-300:] or "it stopped without an explanation"
    for pattern, reason in (
            (r"usage limit|hit your .*limit|limit reached|rate.?limit|quota|out of credits|\b429\b", "the subscription reached its usage limit"),
            (r"not logged in|log ?in again|/login|unauthorized|authenticat|expired.*token|token.*expired|\b401\b", f"the login failed; run `{login}`"),
            (r"model.*(not supported|not found|not exist|not available|no access|unavailable|invalid)|(unknown|invalid) model",
             "the model is not available for this account")):
        if re.search(pattern, text, re.I):
            return NotCompleted(f"{reason}. Message: {text}")
    return NotCompleted(f"it failed. Message: {text}")


def codex_login():
    """Stop unless Codex has the ChatGPT login. Returns the command to log in, for the errors of the review."""
    login = "codex login"
    _, out, err = run(["codex", "login", "status"], 30)
    if "Logged in using ChatGPT" not in out + err:
        raise NotCompleted(f"Codex is not logged in with a ChatGPT subscription; run `{login}`. API keys are not used")
    return login


def validate_report_with_codex(folder, timeout):
    """Ask Codex, with the ChatGPT login, to review the prepared folder. Returns its checked answer."""
    login = codex_login()
    with tempfile.TemporaryDirectory() as private:
        answer = Path(private) / "answer.json"
        code, out, err = run(
            ["codex", "exec", "--sandbox", "read-only", "--skip-git-repo-check", "--ephemeral", "--ignore-user-config",
             "--ignore-rules", "-c", 'forced_login_method="chatgpt"', "-c", 'approval_policy="never"', "--model", CODEX_MODEL,
             "--effort", EFFORT, "--web-search", "disabled", "--no-subagents", "--no-read-memories", "--color", "never", "--json",
             "--output-schema", str(HERE / "schema.json"), "--output-last-message", str(answer), "--cd", str(folder), "-"],
            timeout, folder, (HERE / "prompt.md").read_text(encoding="utf-8"))
        errors = []
        for line in out.splitlines():  # only its error events: the others quote the scanned data
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if event.get("type") in ("error", "turn.failed"):
                errors.append(event.get("message") or (event.get("error") or {}).get("message") or "")
        if code or not answer.is_file():
            raise failure(errors[-1] if errors else err, login)
        return check_answer(answer.read_text(encoding="utf-8"), folder)


def claude_login():
    """Stop unless Claude has the claude.ai login. Returns the command to log in, for the errors of the review."""
    login = "claude auth login"
    _, out, _ = run(["claude", "auth", "status"], 30)
    try:
        status = json.loads(out)
    except ValueError:
        status = {}
    if not (status.get("loggedIn") and status.get("apiProvider") == "firstParty"
            and status.get("authMethod") in ("claude.ai", "oauth_token")):
        raise NotCompleted(f"Claude is not logged in with a Claude subscription; run `{login}`. API keys are not used")
    return login


def validate_report_with_claude(folder, timeout):
    """Ask Claude, with the claude.ai login, to review the prepared folder. Returns its checked answer."""
    login = claude_login()
    code, out, err = run(
        ["claude", "-p", "--model", CLAUDE_MODEL, "--effort", EFFORT, "--safe-mode", "--restricted", "--strict-mcp-config",
         "--tools", "Read,Grep,Glob", "--permission-mode", "dontAsk", "--no-session-persistence", "--output-format", "json",
         "--json-schema", json.dumps(SCHEMA)],
        timeout, folder, (HERE / "prompt.md").read_text(encoding="utf-8"))
    try:
        result = json.loads(out)
    except ValueError:
        raise failure(err or out, login) from None
    if code or result.get("is_error"):
        raise failure(f"{result.get('result') or result.get('subtype') or err} {result.get('api_error_status') or ''}", login)
    return check_answer(result.get("structured_output") or result.get("result"), folder)


# --------------------------------------------------------------- the answer
def conforms(value, schema):
    """The part of JSON Schema that schema.json uses."""
    if schema["type"] == "object":
        return (isinstance(value, dict) and value.keys() == schema["properties"].keys()
                and all(conforms(value[k], s) for k, s in schema["properties"].items()))
    if schema["type"] == "array":
        return isinstance(value, list) and all(conforms(x, schema["items"]) for x in value)
    return isinstance(value, str) and value in schema.get("enum", [value])


def quoted(quote, *texts):
    """Whether every part of the quote is in one of the texts. Spaces and the marks of an omission do not count."""
    parts = [" ".join(p.split()) for p in re.split(r"\.\.\.|…", quote)]
    texts = [" ".join(t.split()) for t in texts]
    return any(parts) and all(any(p in t or p.replace('"', '\\"') in t for t in texts) for p in parts)


def check_answer(answer, folder):
    """Reject an answer without the agreed format, and look for its quotes in the files."""
    if isinstance(answer, str):
        try:
            answer = json.loads(answer)
        except ValueError:
            raise NotCompleted("invalid response: it is not JSON") from None
    if not conforms(answer, SCHEMA):
        raise NotCompleted("invalid response: it does not follow the schema")
    if sorted(c["id"] for c in answer["checks"]) != sorted(CHECKS):
        raise NotCompleted("invalid response: it does not have one result for each check")
    report = (folder / "report.json").read_text(encoding="utf-8")
    page = plain((folder / "index.html").read_text(encoding="utf-8"))
    for issue in answer["issues"]:
        issue["evidence_file"] = Path(issue["evidence_file"]).name
        source = folder / issue["evidence_file"]
        evidence = source.read_text(encoding="utf-8") if issue["evidence_file"] and source.is_file() else ""
        said = quoted(issue["report_quote"], report, page)
        proved = quoted(issue["evidence_quote"], evidence)
        issue["confirmed"] = ((said or issue["type"] == "omission" and not issue["report_quote"])
                              and (proved or issue["type"] in ("unsupported_claim", "misleading_text") and not issue["evidence_quote"]))
    return answer


Reviewer = namedtuple("Reviewer", "model company login review")
REVIEWERS = {"Codex": Reviewer(CODEX_MODEL, "OpenAI", codex_login, validate_report_with_codex),
             "Claude": Reviewer(CLAUDE_MODEL, "Anthropic", claude_login, validate_report_with_claude)}


def companies(names):
    """Who receives the data."""
    return " and ".join(REVIEWERS[name].company for name in names)


def validate(scan, report, domains, timeout, names=tuple(REVIEWERS)):
    """Run the reviewers at the same time. One can fail without affecting the other."""
    def review(name):
        started, result = time.monotonic(), {"model": REVIEWERS[name].model, "effort": EFFORT, "completed": False}
        try:
            result.update(REVIEWERS[name].review(folder, timeout), completed=True)
        except NotCompleted as exc:
            result["error"] = str(exc)
        except Exception as exc:  # a reviewer never stops the run or hides the result of the other one
            result["error"] = f"unexpected error: {type(exc).__name__}: {exc}"
        return {**result, "seconds": round(time.monotonic() - started)}

    with tempfile.TemporaryDirectory(prefix="ai-validation-") as work:
        folder = Path(work).resolve()
        prepare(scan, report, domains, folder)
        pool = ThreadPoolExecutor(len(names))
        try:
            return dict(zip(names, pool.map(review, names)))
        finally:
            stop_reviewers()  # nothing is left running after Ctrl+C
            pool.shutdown()


# --------------------------------------------------------------- output
def clean(text):
    """One line without control characters: the answers quote data that others wrote."""
    return " ".join("".join(" " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in str(text)
                            if unicodedata.category(c) != "Cf").split())


def by_place(results):
    """Issues grouped by hostname, first the names that both reviewers mention. Nothing is merged, so nothing is lost."""
    places = {}
    for name, result in results.items():
        for issue in result.get("issues", []):
            places.setdefault(clean(issue["hostname"] or issue["domain"]).lower() or "whole report", []).append((name, issue))
    for found in places.values():
        found.sort(key=lambda x: SEVERITY.index(x[1]["severity"]))
    return sorted(places.items(), key=lambda p: (-len({name for name, _ in p[1]}), SEVERITY.index(p[1][0][1]["severity"])))


def verdict(results):
    done = [n for n, r in results.items() if r["completed"]]
    places = by_place(results)
    both = sum(len({name for name, _ in found}) > 1 for _, found in places)
    text = "no errors found"
    if places:
        text = f"possible errors in {len(places)} place{'' if len(places) == 1 else 's'}" + (f", {both} found by both reviewers" if both else "")
    if not done:
        return "AI VALIDATION NOT COMPLETED. The report was not reviewed."
    if len(done) < len(results):
        return f"AI VALIDATION PARTLY COMPLETED: only {done[0]} reviewed the report, {text}."
    return f"AI validation completed{f' by {done[0]} only' if len(done) == 1 else ''}: {text}."


def console(results, limit=8, paint=lambda text, style: text):
    colors = {"high": "red", "medium": "yellow", "low": "cyan"}
    out = []
    for name, r in results.items():
        if r["completed"]:
            count = Counter(c["status"] for c in r["checks"])
            detail = (paint(f"{count['pass']} of {len(CHECKS)} checks passed", "green") + ", "
                      + paint(f"{count['fail']} failed", "red" if count["fail"] else "dim")
                      + (f", {count['not_checked']} not checked" if count["not_checked"] else "") + f" ({r['seconds']} s)")
        else:
            detail = paint("NOT COMPLETED", "red") + ": " + clean(r["error"])
        out.append(f"  {paint(f'{name:<7}', 'bold')}{paint(r['model'], 'magenta')}, {r['effort']}: {detail}")
    places = by_place(results)
    for place, found in places[:limit]:
        out += ["", "  " + paint(place, "cyan")]
        for name, i in found:
            out.append(f"    {paint('[' + i['severity'] + ']', colors[i['severity']])} {paint(name, 'bold')}: "
                       f"{i['type'].replace('_', ' ')}. {clean(i['explanation'])}"
                       + ("" if i["confirmed"] else paint(" (UNCONFIRMED: its quotes are not in the files)", "dim")))
    if len(places) > limit:
        out += ["", f"  ... and {len(places) - limit} more in the file below"]
    complete = all(r["completed"] for r in results.values())
    return "\n".join([*out, "", paint(verdict(results), "red" if not complete else "yellow" if places else "green")])


def markdown(results, scan):
    def code(text):
        return "`" + clean(text).replace("`", "'") + "`" if text else "(none)"

    def prose(text):
        return re.sub(r"([\\`*_\[\]<>|])", r"\\\1", clean(text))

    out = ["# AI validation of the report", f"Scan: {code(scan.name)}", f"**{verdict(results)}**",
           "The reviewers can be wrong. Check each point against the evidence before you change anything.", "## Reviewers"]
    for name, r in results.items():
        out.append(f"### {name} ({r['model']}, {r['effort']} effort, {r['seconds']} s)")
        if r["completed"]:
            out += [prose(r["summary"]), "\n".join(["| Check | Result | Note |", "| --- | --- | --- |", *(
                f"| `{c['id']}` | {c['status'].replace('_', ' ')} | {prose(c['note'])} |" for c in r["checks"])])]
        else:
            out.append(f"**Not completed:** {prose(r['error'])}")
    out.append("## Possible errors")
    places = by_place(results)
    for place, found in places:
        out.append(f"### {prose(place)}")
        for name, i in found:
            out.append("\n".join([
                f"**{name}: {i['type'].replace('_', ' ')}, {i['severity']}.** {prose(i['explanation'])}\n",
                f"- **Report:** {code(i['report_quote'])}",
                f"- **Evidence:** {code(i['evidence_quote'])}" + (f" in {code(i['evidence_file'])}" if i["evidence_file"] else ""),
                f"- **Fix:** {prose(i['fix'])}", f"- **Check:** `{i['check']}`",
                "- **Quotes:** " + ("found in the files" if i["confirmed"] else "NOT found in the files, so treat this one with care")]))
    if not places:
        out.append("None." if any(r["completed"] for r in results.values()) else "Unknown: no reviewer finished.")
    return "\n\n".join(out) + "\n"
