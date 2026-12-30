"""Render reports and invoke the native scanner from a Python environment."""
from __future__ import annotations

import argparse
import json
import re
import sys

from . import Report, load_report, scan


def _timeout(value: str) -> float:
    message = "expected a timeout greater than 0 and at most 120 seconds"
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(message) from None
    if not 0 < seconds <= 120:
        raise argparse.ArgumentTypeError(message)
    return seconds


def _clean(value: str) -> str:
    # Reports may come from other people. Keep terminal control characters
    # and invalid Unicode surrogates out of the text report.
    return re.sub(r"[\x00-\x1f\x7f-\x9f\ud800-\udfff]", " ", value)


def _show_text(report: Report) -> None:
    if not report["findings"]:
        print("No findings in the checks that ran.")
    for item in report["findings"]:
        print(f"[{_clean(item['severity'])}] {_clean(item['title'])}: {_clean(item['detail'])}")
        if item["fix"]:
            print(f"  Suggested fix: {_clean(item['fix'])}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="windowssetupdoctorpy")
    sub = parser.add_subparsers(dest="command", required=True)
    saved = sub.add_parser("read", help="Print a validated saved report")
    saved.add_argument("report")
    saved.add_argument("--text", action="store_true", help="Print readable findings instead of JSON")
    run = sub.add_parser("scan", help="Run a trusted local Windows scanner")
    run.add_argument("--exe", help="Absolute path to the installed scanner")
    run.add_argument("--workspace", default=".")
    run.add_argument("--editor-python")
    run.add_argument("--timeout", type=_timeout, default=30, metavar="SECONDS",
                     help="Scan timeout in seconds, greater than 0 and at most 120 (default 30)")
    run.add_argument("--redact", action="store_true", help="Omit local paths and project settings")
    run.add_argument("--text", action="store_true", help="Print readable findings instead of JSON")
    args = parser.parse_args(argv)
    try:
        report = (
            load_report(args.report)
            if args.command == "read"
            else scan(args.workspace, executable=args.exe, editor_python=args.editor_python,
                      redact=args.redact, timeout=args.timeout)
        )
    except (ValueError, OSError, RuntimeError) as error:
        # Keep terminal control characters and source paths from arbitrary parsing
        # errors out of CLI output. The exception remains available in the API.
        public = error if isinstance(error, RuntimeError) else "Input could not be read or is not a supported report. Check the arguments."
        print(str(public), file=sys.stderr)
        return 1
    if args.text:
        _show_text(report)
    else:
        print(json.dumps(report, ensure_ascii=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
