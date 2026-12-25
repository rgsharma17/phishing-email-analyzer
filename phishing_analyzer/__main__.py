"""Explain the phishing warning signs in a saved email (.eml)."""
import argparse
import json
import sys
from pathlib import Path

from .evaluate import FLAGGED, NOT_CHECKED, evaluate, priority
from .message import InputError, Message
from .report import render

INDICATORS = Path(__file__).resolve().parent.parent / "indicators.json"


def main(argv=None):
    parser = argparse.ArgumentParser(prog="phishing_analyzer", description=__doc__)
    parser.add_argument("email", help="the saved email (.eml)")
    parser.add_argument("--protect", action="append", default=[], metavar="DOMAIN",
                        help="a real domain to compare senders and links with (repeatable)")
    parser.add_argument("--mail-server", metavar="NAME",
                        help="your receiving server, as named first in Authentication-Results")
    parser.add_argument("--output", help="write the report here instead of the screen")
    args = parser.parse_args(argv)
    if any("." not in domain.strip(".") for domain in args.protect):
        parser.error("--protect needs a full domain, such as example.com")

    try:
        raw = Path(args.email).read_bytes()
        try:
            message = Message(raw)
        except InputError:
            raise
        except Exception as error:  # hostile emails can break the email library
            raise InputError(f"the email is too malformed to read ({type(error).__name__})")
        indicators = json.loads(INDICATORS.read_text(encoding="utf-8"))
        results = evaluate(indicators, message, args)
        report = render(message, results)
        if args.output:
            Path(args.output).write_text(report, encoding="utf-8")
        else:
            print(report, end="")
    except (InputError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    for r in results:
        print(f"{r['status']:<16}{r['indicator']['id']:<9}{r['indicator']['title']}", file=sys.stderr)
    print(f"Review priority: {priority(results)}", file=sys.stderr)
    statuses = {r["status"] for r in results}
    return 1 if FLAGGED in statuses else 2 if NOT_CHECKED in statuses else 0


if __name__ == "__main__":
    sys.exit(main())
