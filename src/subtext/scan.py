"""Run every rule over every file."""

from __future__ import annotations

import os
from pathlib import Path

from . import __version__
from .extra_chars import ExtraScan, scan_trailing
from .files import USER_PATHS, classify, is_config, is_html, is_markdown, is_texty, read_text, walk
from .markup_rules import mask_code, scan_base64, scan_markup, scan_phrases
from .model import FileResult, Finding, Kind, Report, Severity
from .unicode_rules import UnicodeScan
from .util import plural

_AGENT_DIRS = ("/.claude/", "/.codex/", "/.cursor/", "/.gemini/", "/.github/", "/.windsurf/", "/.roo/", "/.kiro/",
               "/.clinerules/", "/.agents/", "/.claude-plugin/", "/.codex-plugin/")
_AUTOLOADED = "An agent loads this file on its own, so the severity is raised one step."
_AS_UTF8 = "Found when the file is read as UTF-8, which is how a reader sees it that does not take it for UTF-16."
# From a second reading of the same bytes only findings that show text are taken. Read the wrong way, a file is
# noise, and noise has stray control characters and odd letters in it.
_TEXT_RULES = {"ST001", "ST006", "ST007", "ST008", "ST009", "ST010", "ST011"}
BINARY_SHARE = 0.05  # this share of NUL and control characters, and the file is not text whatever its name says
# How common binary formats begin, as they look once the bytes are read as UTF-8: gzip, PNG, zip, PDF, ELF, GIF,
# SQLite, a binary property list, WebAssembly.
_MAGIC = ("\x1f" + chr(0xFFFD) + "\x08", chr(0xFFFD) + "PNG\r\n", "PK\x03\x04", "%PDF-", "\x7fELF", "GIF8",
          "SQLite format 3\x00", "bplist0", "\x00asm")


def scan_text(rel: str, text: str, kind: Kind | None = None) -> list[Finding]:
    """Scan one file's text. rel is the path used for classification and in the report."""
    kind = kind or classify(rel)
    markdown = is_markdown(rel, kind)
    html = is_html(rel)
    config = is_config(rel)

    code = kind is Kind.OTHER and not config and not rel.lower().endswith((".txt", ".log", ".csv", ".svg", ".xml"))
    also = getattr(text, "also", None)
    # A picture or an archive under a text name is full of NUL and control characters. It is reported once, as
    # what it is. The escape character is left out of the count: a log with colours in it is text.
    sample = text[:8192]
    odd = sum(1 for ch in sample if (ch < " " and ch not in "\t\n\r\f\v\x1b") or ch == "\x7f") if not sample.isprintable() else 0
    damaged = odd + sample.count(chr(0xFFFD))  # bytes that were not UTF-8 count too, once there are control characters
    binary = not code and (odd > len(sample) * BINARY_SHARE or (odd >= 3 and damaged > len(sample) * 2 * BINARY_SHARE)
                           or sample.startswith(_MAGIC))
    # NUL bytes come out first. An agent reads the text around them, so the rules must see it joined up.
    nul = text.count("\x00")
    nul_line = text.count("\n", 0, text.index("\x00")) + 1 if nul else 0
    if nul:
        text = text.replace("\x00", "")
    uni = UnicodeScan(rel, escapes=config or kind is Kind.CONFIG, entities=markdown or html,
                      controls=not code and not binary, code=code)
    masked = mask_code(text).split("\n") if markdown and "&" in text else None
    for no, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line.isascii() or "\\" in line or "&" in line or not line.isprintable():
            uni.line(no, line, masked[no - 1] if masked and not config else None)
    findings = uni.finish()
    if binary:
        findings.append(Finding(
            "ST005", Severity.MEDIUM, rel, 1, "Binary content in a file with a text name",
            f"About {round(100 * damaged / len(sample))} in 100 of its first characters are NUL bytes, control characters or "
            "bytes that are not UTF-8, so this is a picture, an archive or other data, or text in an encoding subtext "
            "does not know. subtext looked through it for hidden text all the same.",
        ))
    elif nul and not code:
        findings.append(Finding(
            "ST005", Severity.HIGH, rel, nul_line, f"{plural(nul, 'NUL byte')} in a text file",
            "One NUL byte makes git, grep and most diff views treat the whole file as binary and show none of it. "
            "An agent still reads the text. subtext read the file with the NUL bytes taken out.",
            "", 0, nul,
        ))
    extra = ExtraScan(rel, code)
    for no, line in enumerate(text.split("\n"), 1):
        if not line.isascii():
            extra.line(no, line)
    findings += extra.finish()
    if not code:
        findings += scan_trailing(rel, text)
    findings += scan_markup(rel, kind, text, markdown, html, svg=rel.lower().endswith(".svg"))
    if kind is Kind.CONFIG and not markdown:
        # Agent config is read by an agent and seldom by a person, so its strings and comments get the phrase check.
        findings += scan_phrases(rel, text)
    if markdown or config or kind in (Kind.INSTRUCTIONS, Kind.CONFIG):
        findings += scan_base64(rel, kind, text, markdown)

    if kind in (Kind.INSTRUCTIONS, Kind.CONFIG):
        for f in findings:
            # Low findings exist only because the file is an agent file; they stay low.
            if f.rule in ("ST006", "ST008", "ST009") and f.severity is Severity.LOW:
                continue
            # Visible instructions are what these files are for, and ST011 is matched by phrase.
            if f.rule == "ST011":
                continue
            if f.severity is not Severity.CRITICAL:
                f.severity = f.severity.raised()
                f.detail = (f.detail + " " + _AUTOLOADED).strip()
    if binary:
        # Noise has stray invisible characters, direction marks and look-alike letters in it, here and there. Those
        # say nothing about such a file and are left out. A run, a payload or hidden markup is still reported.
        findings = [f for f in findings
                    if f.rule not in ("ST002", "ST014") and not (f.rule == "ST003" and f.severity is Severity.LOW)]
    if also:
        mine = {(f.rule, f.line, f.title, f.excerpt) for f in findings}
        for f in scan_text(rel, also, kind):
            shows_text = f.rule in _TEXT_RULES or f.title.startswith("Hidden message")
            if shows_text and (f.rule, f.line, f.title, f.excerpt) not in mine:
                f.detail = (f.detail + " " + _AS_UTF8).strip()
                findings.append(f)
    findings.sort(key=lambda f: (-f.severity.rank, f.line, f.rule))
    return findings


def run(
    roots: list[Path],
    excludes: list[str] | None = None,
    ignore: set[str] | None = None,
    include_all: bool = False,
    user: bool = False,
    home: Path | None = None,
) -> Report:
    excludes = excludes or []
    ignore = ignore or set()
    home = home or Path(os.path.expanduser("~"))
    report = Report(version=__version__, root=", ".join(r.resolve().name or "/" for r in roots))

    targets: list[tuple[Path, Path, str]] = []  # (root, file, prefix shown before the relative path)
    many = len(roots) > 1
    for root in roots:
        prefix = (root.as_posix().rstrip("/") + "/") if many and root.is_dir() else ""
        for path in walk(root, excludes, include_all, report.skipped_folders):
            targets.append((root, path, prefix))
    if user:
        for rel in USER_PATHS:
            base = home / rel
            if base.exists():
                for path in walk(base, excludes, include_all):
                    targets.append((home, path, "~/"))

    seen: set[Path] = set()
    for root, path, prefix in targets:
        real = path.resolve()
        if real in seen:
            continue
        seen.add(real)
        rel = path.name if root.is_file() else path.relative_to(root).as_posix()
        text, reason = read_text(path, is_texty(rel))
        if text is None:
            if reason == "binary":
                report.skipped_binary += 1
            elif reason == "large":
                report.skipped_large += 1
            else:
                report.skipped_unreadable += 1
            continue
        report.files_read += 1
        # Classify with the folders above the root too, so `subtext scan .claude/skills` still knows what it is reading.
        kind = classify(rel)
        if kind in (Kind.DOCS, Kind.OTHER):
            full = real.as_posix()
            starts = [i for d in _AGENT_DIRS if (i := full.find(d)) != -1]
            if starts:
                kind = classify(full[min(starts) + 1:])
        shown = prefix + rel
        findings = [f for f in scan_text(rel, text, kind) if f.rule not in ignore]
        for f in findings:
            f.path = shown
        if findings:
            report.files.append(FileResult(shown, kind, findings))
    report.files.sort(key=lambda fr: (-max(f.severity.rank for f in fr.findings), fr.path))
    return report
