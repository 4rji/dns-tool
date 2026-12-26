"""Colors for a person at a terminal. Files, pipes, NO_COLOR and TERM=dumb get plain text."""
import os

CODES = {"bold": "1", "dim": "2", "title": "1;36", "red": "1;31", "green": "32", "yellow": "33", "blue": "94",
         "magenta": "35", "cyan": "36"}
DOMAINS = ("cyan", "magenta", "blue", "green", "yellow")


def painter(stream):
    """A function that colors text for the stream, or returns it as it is."""
    on = stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"
    return lambda text, style: f"\x1b[{CODES[style]}m{text}\x1b[0m" if on else str(text)


def domain_list(domains, paint):
    """The domains in one line, neighbors in different colors."""
    return ", ".join(paint(d, DOMAINS[n % len(DOMAINS)]) for n, d in enumerate(domains))
