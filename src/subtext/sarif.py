"""Render a report as SARIF 2.1.0, the format GitHub code scanning and most CI dashboards read.

Shaped for GitHub's reading of SARIF: every rule carries the descriptions it asks for,
every result carries a fingerprint that survives a change of line number, and paths are
relative URIs. The severity of a subtext finding depends on the finding and not only on
the rule, and GitHub takes the security severity from the rule, so each rule is listed
once for each severity it was found at, as `ST006/high`.
"""

from __future__ import annotations

import hashlib
import os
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
           "link": "is a link out of the scanned folder", "broken link": "is a link to nothing"}


def _uri(path: str) -> str:
    """A relative URI for a path as subtext reports it. Any byte outside the unreserved set is percent-encoded."""
    try:
        raw = os.fsencode(path)
    except UnicodeEncodeError:  # a lone surrogate that did not come from a file name on this system
        raw = path.encode("utf-8", "surrogatepass")
    return quote(raw, safe="/~")


def _fingerprint(rule: str, path: str, title: str, excerpt: str, nth: int) -> str:
    """Stable while the finding stays the same, whatever line it moves to."""
    digest = hashlib.sha256("\x1f".join((rule, path, title, excerpt)).encode("utf-8", "backslashreplace")).hexdigest()
    return f"{digest[:16]}:{nth}"


def render_sarif(report: Report) -> dict:
    rules: list[dict] = []
    index: dict[tuple[str, Severity], int] = {}
    results: list[dict] = []
    seen: dict[tuple[str, str, str, str], int] = {}
    for f in sorted(report.findings, key=lambda f: -f.severity.rank)[:MAX_RESULTS]:
        key = (f.rule, f.severity)
        if key not in index:
            what, fix = RULES[f.rule]
            index[key] = len(rules)
            rules.append({
                "id": f"{f.rule}/{f.severity.value}",
                "name": f"{f.rule} {f.severity.value}",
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
            "ruleId": f"{f.rule}/{f.severity.value}",
            "ruleIndex": index[key],
            "level": _LEVEL[f.severity],
            "message": {"text": f.headline + (f". {f.detail}" if f.detail else "")},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": _uri(f.path), "uriBaseId": "%SRCROOT%"},
                "region": region,
            }}],
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(*same, seen[same])},
            "properties": {"severity": f.severity.value, "count": f.count},
        })
    notes = [{
        "level": "error" if reason in ("unreadable", "failed") else "warning",
        "message": {"text": f"Not read: {safe(path)} {_REASON.get(reason, reason)}" + (f" ({safe(note)})" if note else "")},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": _uri(path), "uriBaseId": "%SRCROOT%"}}}],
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
