"""ai_validation and its step in run.sh, with stand-ins for the codex and claude commands."""
import contextlib
import csv
import io
import json
import os
import pty
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import ai_validation
from ai_validation.__main__ import main
from ai_validation.choose import choose
from tests import test_dashboard
from tests.test_dashboard import CLEAN, HOSTS, ROOT, SERVICE

FINDINGS = CLEAN.replace("## 1. CNSA", "## 1. Certificates that do not cover their hostname (1)\n\n"
                         "Browsers show a warning on these hosts: `mail.example.com:993`.\n\n## 2. CNSA")
CLI = '''#!{python}
import json, os, sys, time
name, args = os.path.basename(sys.argv[0]), sys.argv[1:]
mode, answer = os.environ["FAKE_" + name.upper()], os.environ["FAKE_ANSWER"]
if "status" in args:
    if name == "codex":
        print({{"logged-out": "Not logged in", "api-key": "Logged in using an API key"}}.get(mode, "Logged in using ChatGPT"), file=sys.stderr)
    else:
        print(json.dumps({{"loggedIn": mode != "logged-out", "apiProvider": "firstParty",
                          "authMethod": "api_key" if mode == "api-key" else "claude.ai"}}))
    sys.exit()
with open(os.path.join(os.environ["FAKE_LOG"], name), "w") as log:
    json.dump({{"args": args, "env": sorted(os.environ), "files": sorted(os.listdir()), "prompt": sys.stdin.read()}}, log)
if mode == "slow":
    time.sleep(60)
answer = {{"not-json": "I found nothing.", "wrong-shape": '{{"issues": []}}'}}.get(mode, answer)
error = {{"limit": "You've hit your usage limit. Try again at 5 PM.", "expired": "401 Unauthorized",
         "model": "The model is not supported with this account"}}.get(mode)
if name == "codex":
    print(json.dumps({{"type": "item.completed", "item": {{"text": "429 rate limit in scanned data"}}}}))
    if error:
        print(json.dumps({{"type": "turn.failed", "error": {{"message": error}}}}))
        sys.exit(1)
    open(args[args.index("--output-last-message") + 1], "w").write(answer)
else:
    print(json.dumps({{"is_error": bool(error), "result": error or answer}}))
    sys.exit(bool(error))
'''


def answer(*issues):
    return {"summary": "Reviewed.", "issues": list(issues),
            "checks": [{"id": c, "status": "pass", "note": "Compared."} for c in ai_validation.CHECKS]}


def issue(**changes):
    return {"check": "findings_complete", "severity": "high", "type": "wrong_value", "domain": "example.com",
            "hostname": "mail.example.com", "report_quote": "mail.example.com:993", "evidence_file": "findings.md",
            "evidence_quote": "Browsers show a warning on these hosts", "explanation": "Text.", "fix": "Text.", **changes}


class ValidationTest(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.scan, self.report, self.bin = (self.work / n for n in ("scan", "report", "bin"))
        self.scan.mkdir()
        self.bin.mkdir()
        self.domains = self.work / "domains.txt"
        self.domains.write_text("example.com\nexample.org\n")
        (self.scan / "findings.md").write_text(FINDINGS)
        for name, fields, row in (("hosts.csv", HOSTS, test_dashboard.DashboardTest.host("mail.example.com")),
                                  ("inventory.csv", SERVICE,
                                   test_dashboard.DashboardTest.service("mail.example.com"))):
            with (self.scan / name).open("w", newline="") as stream:
                writer = csv.DictWriter(stream, [*fields, *(f for f in ai_validation.SERVICE if f not in fields)], restval="")
                writer.writeheader()
                writer.writerow(row)
        subprocess.run([sys.executable, "-B", str(ROOT / "summary_builder.py"), str(self.scan), "--domains", str(self.domains),
                        "--out", str(self.report)], check=True, capture_output=True)
        for name in ("codex", "claude"):
            (self.bin / name).write_text(CLI.format(python=sys.executable))
            (self.bin / name).chmod(0o755)

    def validate(self, codex="ok", claude="ok", reply=None, timeout="20", path=None, options=()):
        """Exit code and console text. index.html must be the same afterwards, whatever happens."""
        page = self.report / "index.html"
        before = page.read_bytes() if page.exists() else None
        environment = {"PATH": path or f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE_CODEX": codex, "FAKE_CLAUDE": claude,
                       "FAKE_LOG": str(self.work), "FAKE_ANSWER": json.dumps(reply or answer()), "OPENAI_API_KEY": "secret",
                       "CODEX_API_KEY": "secret", "ANTHROPIC_API_KEY": "secret", "ANTHROPIC_BASE_URL": "https://example.net"}
        with mock.patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()) as console:
            code = main([str(self.scan), str(self.report), "--domains", str(self.domains), "--timeout", timeout, *options])
        self.assertEqual(page.read_bytes() if page.exists() else None, before)
        return code, console.getvalue()

    def results(self):
        return json.loads((self.report / "ai-validation.json").read_text())

    def test_both_reviewers_use_the_subscription_and_a_read_only_copy(self):
        code, console = self.validate()
        self.assertEqual(code, 0, console)
        self.assertIn("AI validation completed: no errors found.", console)
        self.assertIn("no errors found", (self.report / "ai-validation.md").read_text())
        for name, options in (("codex", ["exec", "--sandbox read-only", "--skip-git-repo-check", "--ephemeral",
                                         'forced_login_method="chatgpt"', "--model gpt-6.3-astra", "--effort medium"]),
                              ("claude", ["-p", "--model claude-opus-5-5", "--effort medium", "--tools Read,Grep,Glob",
                                          "--no-session-persistence"])):
            with self.subTest(name):
                call = json.loads((self.work / name).read_text())
                for option in options:
                    self.assertIn(f" {option} ", f" {' '.join(call['args'])} ")
                self.assertFalse([k for k in call["env"] if k.startswith(("OPENAI", "CODEX_API", "ANTHROPIC"))])
                self.assertIn(ai_validation.RUNNING, call["env"])
                self.assertLessEqual({"report.json", "evidence.json", "findings.md", "services.csv"}, set(call["files"]))
                self.assertIn("findings_complete", call["prompt"])

    def test_every_failure_is_told_and_does_not_hide_the_other_reviewer(self):
        for mode, text in (("logged-out", "is not logged in with a"), ("api-key", "API keys are not used"),
                           ("limit", "reached its usage limit"), ("expired", "the login failed"),
                           ("model", "the model is not available"), ("not-json", "invalid response: it is not JSON"),
                           ("wrong-shape", "does not follow the schema")):
            for failing, other in (("codex", "claude"), ("claude", "codex")):
                with self.subTest(mode=mode, reviewer=failing):
                    code, console = self.validate(**{failing: mode})
                    self.assertEqual(code, 1)
                    self.assertIn(text, console)
                    self.assertIn(f"PARTLY COMPLETED: only {other.capitalize()} reviewed", console)

    def test_only_the_chosen_reviewer_gets_the_data(self):
        code, console = self.validate(options=("--reviewers", "claude"))
        self.assertEqual(code, 0)
        self.assertIn("to Anthropic.", console)
        self.assertNotIn("OpenAI", console)
        self.assertIn("AI validation completed by Claude only: no errors found.", console)
        self.assertEqual(list(self.results()), ["Claude"])
        self.assertFalse((self.work / "codex").exists())
        self.assertEqual(self.validate("ok", "limit", options=("--reviewers", "claude"))[0], 1)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.validate(options=("--reviewers", "other"))

    def ask(self, typed, codex="ok", claude="ok", options=(), no_color="1"):
        """ai_validation.choose in a real terminal: exit code, answer for run.sh and what the person sees."""
        terminal, end = pty.openpty()
        try:
            os.write(terminal, typed)
            done = subprocess.run([sys.executable, "-B", "-m", "ai_validation.choose", *options], stdin=end, stderr=end, cwd=ROOT,
                                  stdout=subprocess.PIPE, text=True, timeout=60, env={
                                      **os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}", "FAKE_CODEX": codex,
                                      "FAKE_CLAUDE": claude, "FAKE_LOG": str(self.work), "FAKE_ANSWER": "",
                                      "NO_COLOR": no_color, "TERM": "xterm"})
            return done.returncode, done.stdout.strip(), os.read(terminal, 65536).decode()
        finally:
            os.close(end)
            os.close(terminal)

    def test_the_question_offers_the_available_reviewers(self):
        for typed, modes, answer, text in (
                (b"\n", {}, "codex,claude", "will be sent to OpenAI and Anthropic for review"),
                (b"2\n", {}, "claude", "only Claude: send to Anthropic"),
                (b"x\n1\n", {}, "codex", "Not an option: x"),
                (b"s\n", {}, "", "skip: send nothing"),
                (b"\x04", {}, "", "No answer, so nothing will be sent"),
                (b"\n", {"codex": "logged-out"}, "claude", "will be sent to Anthropic for review"),
                (b"\n", {"claude": "api-key"}, "codex", "will be sent to OpenAI for review"),
                (b"", {"codex": "logged-out", "claude": "logged-out"}, "", "No reviewer is available"),
                (b"", {"codex": "logged-out", "options": ["--yes"]}, "claude", "run `codex login`")):
            with self.subTest(typed=typed, **modes):
                code, chosen, screen = self.ask(typed, **modes)
                self.assertEqual((code, chosen), (0, answer), screen)
                self.assertIn(text, screen)
        self.assertFalse((self.work / "codex").exists() or (self.work / "claude").exists())  # nothing was sent

    def test_colors_only_for_a_person(self):
        code, chosen, screen = self.ask(b"\n", no_color="")
        self.assertEqual((code, chosen), (0, "codex,claude"))  # the answer for run.sh has no colors
        self.assertIn("\x1b[35mgpt-6.3-astra\x1b[0m", screen)
        self.assertNotIn("\x1b", self.ask(b"\n")[2])  # NO_COLOR
        self.validate(reply=answer(issue()))
        plain = ai_validation.console(self.results())
        colored = ai_validation.console(self.results(), paint=lambda text, style: f"<{style}>{text}</>")
        self.assertEqual(re.sub(r"<\w+>|</>", "", colored), plain)
        self.assertIn("<red>[high]</>", colored)

    def test_without_a_terminal_nobody_confirms(self):
        done = subprocess.run([sys.executable, "-B", "-m", "ai_validation.choose"], stdin=subprocess.DEVNULL, capture_output=True,
                              text=True, cwd=ROOT)
        self.assertEqual((done.returncode, done.stdout), (0, ""))
        self.assertIn("Use -y", done.stderr)

    def test_one_available_reviewer_has_no_menu_numbers(self):
        shown = []
        self.assertEqual(choose({"Codex": "not installed", "Claude": ""}, lambda: "\n", lambda text, end="": shown.append(text)), ["Claude"])
        self.assertNotIn("[1]", "".join(shown))
        self.assertIn("NOT AVAILABLE, not installed", "".join(shown))

    def test_timeout(self):
        code, console = self.validate("slow", "slow", timeout="1")
        self.assertEqual(code, 1)
        self.assertEqual(console.count("no answer after 1 seconds"), 2)
        self.assertIn("AI VALIDATION NOT COMPLETED", console)
        self.assertIn("Unknown: no reviewer finished.", (self.report / "ai-validation.md").read_text())

    def test_commands_that_are_not_installed(self):
        code, console = self.validate(path=str(self.work / "nothing"))
        self.assertEqual(code, 1)
        self.assertIn("the codex command is not installed", console)
        self.assertIn("the claude command is not installed", console)

    def test_missing_or_damaged_report(self):
        (self.report / "index.html").write_text("<html></html>")
        code, console = self.validate()
        self.assertEqual(code, 1)
        self.assertIn("expected structure", console)
        (self.report / "index.html").unlink()
        code, console = self.validate()
        self.assertEqual(code, 1)
        self.assertIn("missing files", console)
        self.assertFalse((self.work / "codex").exists())  # nothing was sent

    def test_every_issue_is_shown_and_its_quotes_checked(self):
        code, console = self.validate(reply=answer(
            issue(explanation="First."), issue(explanation="Second.", evidence_file="/tmp/copy/findings.md"),
            issue(hostname="www.example.com", evidence_quote="made up", severity="low", explanation="A \x1b[31mcolor")))
        self.assertEqual(code, 0)  # the validation was completed, whatever it found
        self.assertIn("possible errors in 2 places, 2 found by both reviewers", console)
        document = (self.report / "ai-validation.md").read_text()
        for name in ("Codex", "Claude"):
            for text in ("First.", "Second."):  # two problems of the same name stay apart
                self.assertIn(f"[high] {name}: wrong value. {text}", console)
                self.assertIn(f"**{name}: wrong value, high.** {text}", document)
        self.assertEqual(console.count("UNCONFIRMED"), 2)
        self.assertNotIn("\x1b", console)
        self.assertEqual([(i["confirmed"], i["evidence_file"]) for i in self.results()["Codex"]["issues"]],
                         [(True, "findings.md"), (True, "findings.md"), (False, "findings.md")])

    def test_quotes(self):
        for quote, text, found in (("a  b", "x a b", True), ('{"k": 1}', '"{\\"k\\": 1}"', True), ("one ... two", "one 1 two", True),
                                   ("one ... three", "one two", False), ("", "text", False), ("...", "text", False)):
            with self.subTest(quote):
                self.assertEqual(ai_validation.quoted(quote, text), found)


class RunScriptTest(unittest.TestCase):
    """run.sh with a stand-in for .venv/bin/python that writes down its arguments."""

    def run_script(self, *options, review=0, choice="codex,claude", asked=0, **environment):
        with tempfile.TemporaryDirectory() as work:
            work = Path(work)
            shutil.copy(ROOT / "run.sh", work)
            (work / ".venv/bin").mkdir(parents=True)
            (work / "domains.txt").write_text("example.com\n")
            for path, text in ((".venv/bin/python", f'''#!/bin/bash
echo "$*" >> {work}/calls
case "$*" in
  *cnsa_scan*--no-tls*) ;;
  *cnsa_scan*) for a; do [ "${{last:-}}" = --out ] && touch "$a/hosts.csv"; last="$a"; done ;;
  *ai_validation.choose*) echo "{choice}"; exit {asked} ;;
  *ai_validation*) exit {review} ;;
esac'''), ("open", "#!/bin/sh\n"), ("xdg-open", "#!/bin/sh\n")):
                (work / path).write_text(text)
                (work / path).chmod(0o755)
            done = subprocess.run(["bash", str(work / "run.sh"), *options], capture_output=True, text=True, cwd=work,
                                  env={**os.environ, "PATH": f"{work}{os.pathsep}{os.environ['PATH']}", **environment})
            calls = (work / "calls").read_text() if (work / "calls").exists() else ""
            return done.returncode, done.stdout + done.stderr, calls

    def test_validation_runs_after_the_dashboard(self):
        code, _, calls = self.run_script("domains.txt", "--no-crtsh")
        self.assertEqual(code, 0)
        self.assertLess(calls.index("summary_builder.py"), calls.index("-m ai_validation output/"))

    def test_it_asks_before_the_scan_and_uses_the_answer(self):
        code, _, calls = self.run_script("domains.txt", choice="claude")
        self.assertEqual(code, 0)
        self.assertLess(calls.index("ai_validation.choose"), calls.index("cnsa_scan"))
        self.assertIn("--reviewers claude\n", calls)

    def test_nothing_chosen(self):
        code, console, calls = self.run_script("domains.txt", choice="")
        self.assertEqual(code, 0)
        self.assertIn("the report was not reviewed", console)
        self.assertIn("summary_builder.py", calls)
        self.assertNotIn("-m ai_validation output/", calls)

    def test_cancelled_question_starts_no_scan(self):
        code, _, calls = self.run_script("domains.txt", asked=130)
        self.assertEqual(code, 130)
        self.assertNotIn("cnsa_scan", calls)

    def test_yes_does_not_ask_and_skip_wins(self):
        code, _, calls = self.run_script("domains.txt", "-y", "--no-crtsh")
        self.assertEqual(code, 0)
        self.assertIn("ai_validation.choose --yes\n", calls)
        self.assertIn("--axfr --no-crtsh --domains", calls)
        for options in (("-y", "-sk"), ("-sk", "--yes")):
            self.assertNotIn("ai_validation", self.run_script("domains.txt", *options)[2])

    def test_skip_option_in_any_position(self):
        for options in (("domains.txt", "-sk", "--no-crtsh"), ("--skip-ai-validation", "domains.txt", "--no-crtsh")):
            with self.subTest(options):
                code, console, calls = self.run_script(*options)
                self.assertEqual(code, 0)
                self.assertIn("AI validation skipped", console)
                self.assertNotIn("ai_validation", calls)
                self.assertNotIn("-sk", calls)
                self.assertNotIn("--skip", calls)
                self.assertIn("--axfr --no-crtsh --domains", calls)

    def test_failed_validation_does_not_fail_the_scan(self):
        code, console, _ = self.run_script("domains.txt", review=1)
        self.assertEqual(code, 0)
        self.assertIn("were not changed", console)

    def test_discovery_only_has_nothing_to_validate(self):
        self.assertNotIn("ai_validation", self.run_script("domains.txt", "--no-tls")[2])

    def test_only_the_fingerprint_in_any_position(self):
        for options in (("domains.txt", "-fp", "--ports", "443"), ("--fingerprint-only", "domains.txt", "-y", "--ports", "443")):
            with self.subTest(options):
                code, console, calls = self.run_script(*options)
                self.assertEqual(code, 0)
                self.assertRegex(calls, r"-m cnsa_scan --fingerprint-only --ports 443 --domains \S+ --out output/\d+T\d+Z-fp\n")
                self.assertRegex(console, r"Web fingerprint: \S+Z-fp/web\.html")
                for other in ("ai_validation", "summary_builder", "--wordlist", "--axfr"):
                    self.assertNotIn(other, calls)
        self.assertIn(" --fingerprint ", self.run_script("domains.txt")[2])  # part of the full scan

    def test_a_reviewer_cannot_start_a_scan(self):
        code, console, calls = self.run_script("domains.txt", AI_VALIDATION_RUNNING="1")
        self.assertEqual((code, calls), (1, ""))
        self.assertIn("cannot start a scan", console)


if __name__ == "__main__":
    unittest.main()
