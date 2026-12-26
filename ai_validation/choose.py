"""python -m ai_validation.choose [--yes]: find the available reviewers and ask which ones review the report.

run.sh calls it before the scan starts. With --yes it does not ask and takes all the available ones.
The question goes to the terminal (stderr). The answer goes to stdout for run.sh: "codex,claude", "codex", "claude" or nothing.
"""
import sys
from concurrent.futures import ThreadPoolExecutor

from dns_tool.colors import painter

from . import EFFORT, REVIEWERS, NotCompleted, clean, companies, stop_reviewers


def problem(name):
    """Why a reviewer cannot be used, or nothing if it is installed and logged in. It sends no scan data."""
    try:
        REVIEWERS[name].login()
    except (NotCompleted, OSError) as exc:
        return clean(exc)
    return ""


def options(ready):
    """What each answer means. Enter is always every reviewer that is available."""
    found = {"": ready}
    if len(ready) > 1:
        found |= {str(n): [name] for n, name in enumerate(ready, 1)}
    return {**found, "s": []}


def choose(problems, read, show, ask=True, paint=lambda text, style: text):
    """Tell what will be sent and to whom, and return the reviewers that the person confirms."""
    ready = [name for name, reason in problems.items() if not reason]
    show(paint("== AI validation", "title"))
    for name, reason in problems.items():
        r = REVIEWERS[name]
        show("   " + paint(f"{name + ':':<8}", "bold")
             + (f"{paint('NOT AVAILABLE', 'red')}, {reason}" if reason
                else f"{paint('available', 'green')} ({paint(r.model, 'magenta')}, {EFFORT})"))
    if not ready:
        show(paint("   No reviewer is available. The scan continues, but nobody will review the report.", "yellow"))
        return []
    show(f"\n   When the scan ends, the report and its evidence (hostnames, addresses, certificates, web software\n"
         f"   and weaknesses) will be sent to {paint(companies(ready), "yellow")} for review.\n")
    if not ask:
        return ready
    answers = options(ready)
    for key, names in answers.items():
        what = f"{'only ' if len(names) < len(ready) else ''}{paint(' and '.join(names), 'bold')}: send to {paint(companies(names), 'yellow')}"
        show("   " + paint(f"[{key or 'Enter'}]".ljust(9), "cyan") + (what if names else "skip: send nothing"))
    while True:
        show(paint("   Your choice: ", "bold"), end="")
        line = read()
        if not line:  # end of the input: nobody confirmed
            show(paint("\n   No answer, so nothing will be sent.", "yellow"))
            return []
        if (key := line.strip().lower()) in answers:
            return answers[key]
        show(paint(f"   Not an option: {clean(line)}", "red"))


def main(ask):
    def show(text, end="\n"):
        print(text, end=end, file=sys.stderr, flush=True)

    paint = painter(sys.stderr)
    if ask and not (sys.stdin.isatty() and sys.stderr.isatty()):
        show("== AI validation skipped: there is no terminal to confirm it. Use -y to send the report without asking.")
        return 0
    pool = ThreadPoolExecutor(len(REVIEWERS))
    try:
        problems = dict(zip(REVIEWERS, pool.map(problem, REVIEWERS)))
        print(",".join(choose(problems, sys.stdin.readline, show, ask, paint)).lower())
    except KeyboardInterrupt:
        show(paint("\nCancelled. Nothing was scanned or sent.", "yellow"))
        return 130
    finally:
        stop_reviewers()
        pool.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main(ask="--yes" not in sys.argv[1:]))
