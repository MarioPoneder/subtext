"""Render a report as SARIF 2.1.0, the format GitHub code scanning and most CI dashboards read.

Shaped for GitHub's reading of SARIF: every rule carries the descriptions it asks for,
every result carries a fingerprint that survives a change of line number, and paths are
relative URIs.

A rule has one id, such as `ST006`, whatever the severity of a finding. GitHub tells
alerts apart by rule id, so an id with the severity in it would close an alert and open
a new one each time a severity changed. The severity of a finding is in its `level` and
its `properties`. GitHub takes the security severity from the rule and not from the
result, so a rule carries the highest severity it was found at in this run.
"""

from __future__ import annotations

import hashlib
import os
import re
from urllib.parse import quote

from .model import Report, Severity
from .rules import RULES
from .util import safe

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_RESULTS = 25_000  # GitHub reads no more than this from one run
_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning", Severity.LOW: "note"}
# GitHub's bands: over 9.0 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, 0.1 to 3.9 low.
_SCORE = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0", Severity.LOW: "2.0"}
_REASON = {"large": "is over 1 MB", "unreadable": "could not be opened", "failed": "made a rule fail",
           "link": "is a link out of the scanned folder", "broken link": "is a link to nothing", "missing": "is in the list and does not exist",
           "deleted": "is in the list and does not exist, and was passed over as deleted",
           "outside": "is in the list and outside the current folder", "special": "is a pipe or a device"}


_DRIVE = re.compile(r"[A-Za-z]:")
_MARKUP = re.compile(r"[\\\[\]<]")


def _plain(text: str) -> str:
    """Text for a SARIF message, which a viewer may render: `[text](target)` is a link there, and GitHub reads Markdown.

    A backslash before a bracket or a backslash is how SARIF spells the character itself. The same before "<"
    keeps a tag or an autolink copied from a scanned file from being one.
    """
    return _MARKUP.sub(lambda m: "\\" + m.group(0), text)


def _uri(path: str, base: str = "") -> str:
    """A relative URI for a path as subtext reports it. Any byte outside the unreserved set is percent-encoded.

    The path of a file under the scanned folder is already relative to it. Other names come from outside: the
    name given to standard input with --as, a root given as an absolute path, a file under the home folder. Such
    a name is made relative to base when it lies under it, and otherwise loses what makes it point elsewhere:
    the leading slash or drive, every "." and "..", and a leading "~". What is left names no file outside
    the checkout, and the message still shows the path as subtext reports it.
    """
    base = base.replace(os.sep, "/").rstrip("/")
    if base and path.startswith(base + "/"):
        path = path[len(base) + 1:]
    parts = [p for p in path.split("/") if p not in ("", ".", "..")]
    if parts and _DRIVE.fullmatch(parts[0]):
        parts = parts[1:]
    if parts and parts[0] == "~":
        parts[0] = "user-home"
    path = "/".join(parts) or "standard-input"
    try:
        raw = os.fsencode(path)
    except UnicodeEncodeError:  # a lone surrogate that did not come from a file name on this system
        raw = path.encode("utf-8", "surrogatepass")
    return quote(raw, safe="/")


def _fingerprint(rule: str, path: str, title: str, excerpt: str, nth: int) -> str:
    """Stable while the finding stays the same, whatever line it moves to."""
    digest = hashlib.sha256("\x1f".join((rule, path, title, excerpt)).encode("utf-8", "backslashreplace")).hexdigest()
    return f"{digest[:16]}:{nth}"


def render_sarif(report: Report, base: str | None = None) -> dict:
    """base is the folder that absolute paths are made relative to: the working folder unless given."""
    base = os.getcwd() if base is None else base
    rules: list[dict] = []
    index: dict[str, int] = {}
    results: list[dict] = []
    seen: dict[tuple[str, str, str, str], int] = {}
    for f in sorted(report.findings, key=lambda f: -f.severity.rank)[:MAX_RESULTS]:
        if f.rule not in index:
            # Sorted by severity, so the first finding of a rule is its highest in this run.
            what, fix = RULES[f.rule]
            index[f.rule] = len(rules)
            rules.append({
                "id": f.rule,
                "name": f.rule,
                "shortDescription": {"text": what.split(". ")[0][:1000]},
                "fullDescription": {"text": what[:1000]},
                "help": {"text": f"{what}.\n\nFix: {fix}"},
                "defaultConfiguration": {"level": _LEVEL[f.severity]},
                "properties": {"tags": ["security", "hidden-instructions"], "security-severity": _SCORE[f.severity]},
            })
        same = (f.rule, f.path, f.title, f.excerpt)
        seen[same] = seen.get(same, 0) + 1
        region = {"startLine": max(f.line, 1)}
        if f.col:
            region["startColumn"] = f.col
        results.append({
            "ruleId": f.rule,
            "ruleIndex": index[f.rule],
            "level": _LEVEL[f.severity],
            "message": {"text": _plain(f"{f.severity.value.capitalize()}. {f.headline}" + (f". {f.detail}" if f.detail else ""))},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _uri(f.path, base), "uriBaseId": "%SRCROOT%"},
                "region": region,
            }}],
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(*same, seen[same])},
            "properties": {"severity": f.severity.value, "security-severity": _SCORE[f.severity], "count": f.count},
        })
    notes = [{
        "level": "error" if reason in ("unreadable", "failed", "missing", "outside") else "note" if reason == "deleted" else "warning",
        "message": {"text": _plain(f"Not read: {safe(path)} {_REASON.get(reason, reason)}" + (f" ({safe(note)})" if note else ""))},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(path, base), "uriBaseId": "%SRCROOT%"}}}],
    } for path, reason, note in report.not_read]
    if len(report.findings) > MAX_RESULTS:
        notes.append({"level": "warning", "message": {
            "text": f"{len(report.findings) - MAX_RESULTS} findings were left out: a SARIF run holds at most {MAX_RESULTS}."}})
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "subtext",
                "version": report.version,
                "informationUri": "https://github.com/mhl42/subtext",
                "rules": rules,
            }},
            "invocations": [{"executionSuccessful": report.errors == 0, "toolExecutionNotifications": notes}],
            "results": results,
        }],
    }
