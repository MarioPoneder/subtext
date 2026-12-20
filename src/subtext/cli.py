"""Command line entry point."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .files import classify, decode
from .model import FileResult, Report, Severity
from .report import render_markdown, render_text
from .reveal import reveal
from .rules import RULES
from .scan import run, scan_text
from .util import no_command, safe


def _open_streams() -> None:
    """Make sure printing a report cannot fail.

    When output is piped or redirected on Windows, Python encodes it with the legacy code
    page, and one character outside it raises UnicodeEncodeError in the middle of a report.
    Reports are UTF-8 unless PYTHONIOENCODING says otherwise, and a character that still
    cannot be encoded is written as an escape.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("_", "-")
        try:
            if encoding not in ("utf-8", "utf8") and not os.environ.get("PYTHONIOENCODING"):
                reconfigure(encoding="utf-8", errors="backslashreplace")
            else:
                reconfigure(errors="backslashreplace")
        except (ValueError, OSError):
            pass


def _shown(message: str) -> str:
    """A message with a name from the command line in it, safe to print to a terminal and to a CI log."""
    return no_command(safe(message))


def _text(data: bytes) -> str:
    text = decode(data, texty=True)
    return text if text is not None else data.decode("utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _open_streams()
    parser = argparse.ArgumentParser(
        prog="subtext",
        description="Find instructions that are hidden from people and readable by AI agents.",
    )
    parser.add_argument("--version", action="version", version=f"subtext {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan files and folders and print a report")
    scan.add_argument("paths", nargs="*", default=["."],
                      help="files or folders to scan (default: current folder). Use - to read standard input")
    scan.add_argument("--files-from", metavar="FILE",
                      help="scan the files named in FILE, separated by NUL bytes, such as the output of "
                           "`git diff --name-only --diff-filter=ACMR -z`. Use - for standard input. Write the list with -z: "
                           "without it git puts a name with a line break or an unusual character in quotation marks, and "
                           "such a name is not found. A list without a NUL byte is read as one name to a line. The names "
                           "are relative to the current folder, and one outside it is not read. A name that does not "
                           "exist counts as not read (status 2) unless --missing-ok is given")
    scan.add_argument("--missing-ok", action="store_true",
                      help="with --files-from: the list also names files the change deleted, so pass over a name that does "
                           "not exist. A name in quotation marks is still counted as not read")
    scan.add_argument("--user", action="store_true",
                      help="also scan the agent instruction files in your home folder (skills, commands, plugins, rules)")
    scan.add_argument("--home", type=Path, help="home folder used by --user (default: yours)")
    scan.add_argument("--exclude", action="append", default=[], metavar="GLOB",
                      help="skip paths that match, relative to the scanned folder. Can be repeated")
    scan.add_argument("--ignore", action="append", default=[], metavar="RULE", help="drop a rule, such as ST011. Can be repeated")
    scan.add_argument("--all", action="store_true", help="also read vendored and build folders such as node_modules")
    scan.add_argument("--as", dest="as_name", metavar="NAME",
                      help="with -, treat standard input as a file with this name, such as CLAUDE.md")
    scan.add_argument("-v", "--verbose", action="store_true", help="full report with details and fixes (Markdown)")
    scan.add_argument("--format", choices=["text", "md", "json", "sarif"], default="text",
                      help="text: short summary (default); md: full Markdown report; json: everything; "
                           "sarif: SARIF 2.1.0 for GitHub code scanning")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.add_argument("--fail-on", choices=[s.value for s in Severity],
                      help="exit with status 1 if any finding is at or above this severity (for CI). "
                           "Status 2 means the scan could not read something it should have, with or without this option "
                           "and whatever was found")

    rev = sub.add_parser("reveal", help="print the lines of a file that hold invisible characters, spelled out")
    rev.add_argument("file", help="file to read. Use - for standard input")

    sub.add_parser("rules", help="list the rules")
    sub.add_parser("selftest", help="build one sample of each trick in memory and check that it is caught")

    args = parser.parse_args(argv)

    if args.command == "rules":
        for rule, (what, _fix) in RULES.items():
            print(f"{rule}  {what}")
        return 0

    if args.command == "selftest":
        from .selftest import run as selftest

        text, missed = selftest()
        sys.stdout.write(text)
        return 1 if missed else 0

    if args.command == "reveal":
        if args.file == "-":
            text = _stdin()
        else:
            try:
                text = _text(Path(args.file).read_bytes())
            except OSError as exc:
                parser.error(_shown(f"cannot read {args.file}: {exc.strerror or type(exc).__name__}"))
        sys.stdout.write(reveal(text))
        return 0

    ignore = {r.upper() for r in args.ignore}
    unknown = ignore - set(RULES)
    if unknown:
        parser.error(_shown(f"unknown rule: {', '.join(sorted(unknown))}"))

    if args.files_from and args.paths != ["."]:
        parser.error("give either paths or --files-from, not both")
    if args.missing_ok and not args.files_from:
        parser.error("--missing-ok is for a list given with --files-from")
    # After "--" every argument is a file name, and so is "-": pre-commit hands over a file of that name like any other.
    given = list(sys.argv[1:] if argv is None else argv)
    named = "--" in given and given[given.index("--") + 1:] == ["-"]
    if args.files_from:
        try:
            data = sys.stdin.buffer.read() if args.files_from == "-" else Path(args.files_from).read_bytes()
        except OSError as exc:
            parser.error(f"cannot read {safe(args.files_from)}: {exc.strerror or type(exc).__name__}")
        # `git diff -z` ends every name with a NUL byte, because a name can hold a line break. A list with a NUL
        # byte in it is split there and nowhere else. A list without one has a name to a line.
        names = data.split(b"\0") if b"\0" in data else [name.rstrip(b"\r") for name in data.split(b"\n")]
        listed = [os.fsdecode(name) for name in names]
        report = run([Path(name) for name in listed if name.strip()], excludes=args.exclude, ignore=ignore,
                     include_all=args.all, user=args.user, home=args.home, listed=True, missing_ok=args.missing_ok)
    elif args.paths == ["-"] and not named:
        name = args.as_name or "stdin.md"
        findings = [f for f in scan_text(name, _stdin()) if f.rule not in ignore]
        report = Report(version=__version__, root="standard input", files_read=1)
        if findings:
            report.files.append(FileResult(name, classify(name), findings))
    else:
        roots = [Path(p) for p in args.paths]
        missing, closed = [], []
        for p in roots:
            try:
                os.stat(p)
            except (FileNotFoundError, NotADirectoryError):
                missing.append(str(p))
            except OSError as exc:
                closed.append(f"{p}: {exc.strerror or type(exc).__name__}")
        if missing:
            parser.error(_shown(f"no such file or folder: {', '.join(missing)}"))
        if closed:
            parser.error(_shown(f"cannot read {', '.join(closed)}"))
        report = run(roots, excludes=args.exclude, ignore=ignore, include_all=args.all, user=args.user, home=args.home)

    if args.format == "json":
        # "##[" is spelled so that no line of the report is a command to a CI log reader. It reads back the same.
        text = json.dumps(report.to_dict(), indent=2, ensure_ascii=True).replace("##[", "#\\u0023[") + "\n"
    elif args.format == "sarif":
        from .sarif import render_sarif

        text = json.dumps(render_sarif(report), indent=2, ensure_ascii=True).replace("##[", "#\\u0023[") + "\n"
    elif args.format == "md" or args.verbose:
        text = render_markdown(report)
    else:
        text = render_text(report)
    if args.output:
        # Always UTF-8 with LF, whatever the platform, so a report is the same file everywhere.
        try:
            args.output.write_text(text, encoding="utf-8", errors="backslashreplace", newline="\n")
        except OSError as exc:
            print(_shown(f"subtext: cannot write {args.output}: {exc.strerror or type(exc).__name__}"), file=sys.stderr)
            return 2
        print(_shown(f"Wrote {args.output} ({len(report.findings)} findings)"), file=sys.stderr)
    else:
        sys.stdout.write(text)

    if report.errors:
        # Something that should have been read was not, and the report says what. 0 and 1 are verdicts on a
        # complete scan, so this comes first: findings at the threshold do not turn an incomplete scan into a 1.
        print(f"subtext: the scan is incomplete, {report.errors} could not be read", file=sys.stderr)
        return 2
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in report.findings):
            return 1
    return 0


def _stdin() -> str:
    return _text(sys.stdin.buffer.read())


if __name__ == "__main__":
    raise SystemExit(main())
