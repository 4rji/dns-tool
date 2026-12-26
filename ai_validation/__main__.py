"""python -m ai_validation SCAN_FOLDER REPORT_FOLDER --domains FILE"""
import argparse
import json
import os
import sys
from pathlib import Path

from dns_tool.colors import painter

from . import REVIEWERS, NotCompleted, clean, companies, console, markdown, validate


def reviewers(text):
    wanted = {x.strip().lower() for x in text.split(",")}
    if not wanted <= {name.lower() for name in REVIEWERS}:
        raise argparse.ArgumentTypeError("use codex, claude or codex,claude")
    return [name for name in REVIEWERS if name.lower() in wanted]


def main(argv=None):
    p = argparse.ArgumentParser(prog="ai_validation", description="Review a finished dashboard with Codex CLI and Claude CLI")
    p.add_argument("scan", type=Path, help="scan folder, with findings.md, hosts.csv and inventory.csv")
    p.add_argument("report", type=Path, help="report folder, with index.html")
    p.add_argument("--domains", type=Path, required=True, help="domain list that the scan used")
    p.add_argument("--reviewers", type=reviewers, default=list(REVIEWERS), metavar="LIST",
                   help="codex, claude or codex,claude (default: both)")
    p.add_argument("--timeout", type=int, default=os.environ.get("AI_VALIDATION_TIMEOUT", "900"),
                   help="seconds for each reviewer (default: AI_VALIDATION_TIMEOUT or 900)")
    args = p.parse_args(argv)
    paint = painter(sys.stdout)
    print(f"   Sending the report and its evidence to {paint(companies(args.reviewers), 'yellow')}. Time limit: {args.timeout} s.", flush=True)
    try:
        results = validate(args.scan, args.report, args.domains, args.timeout, args.reviewers)
    except (NotCompleted, OSError, ValueError, KeyError) as exc:
        print("\n" + paint(f"AI VALIDATION NOT COMPLETED. The report was not reviewed: {clean(exc)}", "red"))
        return 1
    except KeyboardInterrupt:
        print("\n" + paint("AI VALIDATION NOT COMPLETED. It was interrupted.", "red"))
        return 130
    print("\n" + console(results, paint=paint))
    (args.report / "ai-validation.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.report / "ai-validation.md").write_text(markdown(results, args.scan.resolve()), encoding="utf-8")
    print(f"Details: {paint(args.report / 'ai-validation.md', 'green')}")
    return 0 if all(r["completed"] for r in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
