"""Render a report as a short summary or as full Markdown.

Everything that comes from a scanned folder is untrusted here: the hidden text, and also
the names of files and folders, which on Linux and macOS can hold escape sequences, line
breaks and markup. Names go through safe() before they are printed, and the Markdown
report keeps them and the hidden text inside code spans.
"""

from __future__ import annotations

import re

from .model import Kind, Report, Severity
from .rules import RULES
from .util import no_command, plural, safe

TOP = 3  # findings shown per file in the short summary


def _summary(report: Report) -> str:
    counts = report.counts()
    parts = [f"{n} {name}" for name, n in counts.items() if n]
    return f"{plural(report.files_read, 'file')} read, " + (", ".join(parts) if parts else "nothing hidden found")


NAMED = 3  # files named for each reason in the "Not read" line


def _skipped(report: Report, name=safe) -> str:
    def named(reason: str) -> str:
        rows = [(p, n) for p, r, n in report.not_read if r == reason]
        if not rows:
            return ""
        shown = [name(p) + (" has its start read" if n == "start read" else f": {safe(n)}" if n and reason != "link" else "")
                 for p, n in rows[:NAMED]]
        return " (" + ", ".join(shown) + (f" and {len(rows) - NAMED} more" if len(rows) > NAMED else "") + ")"

    def count(reason: str) -> int:
        return sum(1 for _p, r, _n in report.not_read if r == reason)

    parts = []
    if report.skipped_binary:
        parts.append(f"{report.skipped_binary} binary")
    if report.skipped_large:
        parts.append(f"{report.skipped_large} over 1 MB" + named("large"))
    if report.skipped_unreadable:
        parts.append(f"{report.skipped_unreadable} unreadable" + named("unreadable"))
    if count("special"):
        parts.append(f"{count('special')} that {'is' if count('special') == 1 else 'are'} a pipe or a device"
                     + named("special"))
    if count("failed"):
        parts.append(f"{count('failed')} that subtext failed on" + named("failed"))
    if count("link"):
        parts.append(f"{plural(count('link'), 'link')} out of the scanned folder" + named("link"))
    if count("broken link"):
        parts.append(f"{plural(count('broken link'), 'broken link')}" + named("broken link"))
    if count("missing"):
        parts.append(f"{plural(count('missing'), 'listed file')} that {'does' if count('missing') == 1 else 'do'} not exist"
                     + named("missing"))
    if count("deleted"):
        parts.append(f"{plural(count('deleted'), 'listed file')} passed over as deleted" + named("deleted"))
    if count("outside"):
        parts.append(f"{plural(count('outside'), 'listed file')} outside the current folder" + named("outside"))
    if report.skipped_folders:
        names = sorted({name(n) for n in report.skipped_folders})
        shown = ", ".join(names[:4]) + (f" and {len(names) - 4} more" if len(names) > 4 else "")
        parts.append(f"{plural(len(names), 'folder')} skipped by default ({shown}; --all reads them)")
    return ", ".join(parts)


def _incomplete(report: Report) -> str:
    if not report.errors:
        return ""
    return (f"The scan is incomplete: {plural(report.errors, 'file or folder', 'files or folders')} "
            "that should have been read could not be.")


def render_text(report: Report) -> str:
    lines = [f"subtext {report.version} in {safe(report.root)}: {_summary(report)}"]
    low_total = low_files = 0
    for fr in report.files:
        loud = [f for f in fr.findings if f.severity is not Severity.LOW]
        low = len(fr.findings) - len(loud)
        low_total += low
        low_files += 1 if low else 0
        if not loud:
            continue
        lines.append("")
        lines.append(safe(fr.path) + (f"  ({fr.kind.value})" if fr.kind in (Kind.INSTRUCTIONS, Kind.CONFIG) else ""))
        for f in loud[:TOP]:
            lines.append(f"  {f.severity.value.upper():<9} {f.where:<7} {f.headline}")
        if len(loud) > TOP:
            lines.append(f"  ... {len(loud) - TOP} more")
    if low_total:
        lines.append("")
        lines.append(f"{plural(low_total, 'low finding')} in {plural(low_files, 'file')}. --verbose lists them.")
    skipped = _skipped(report)
    if skipped:
        lines.append("")
        lines.append(f"Not read: {skipped}.")
    if report.errors:
        lines.append("")
        lines.append(_incomplete(report))
    return "\n".join(no_command(line) for line in lines) + "\n"


def _code(s: str) -> str:
    """A Markdown code span that holds s exactly. Nothing inside a code span is rendered as markup."""
    s = safe(s)
    longest = max((len(run) for run in re.findall("`+", s)), default=0)
    fence = "`" * (longest + 1)
    pad = " " if s.startswith("`") or s.endswith("`") or not s.strip() else ""
    return f"{fence}{pad}{s}{pad}{fence}"


_WORD = re.compile(r"[A-Za-z0-9'(),;-]*[A-Za-z0-9'()][.,:;!?]*")
_OPENS_BLOCK = re.compile(r"[-\d]")


def _plain(s: str, opens: bool = True) -> str:
    """Prose for a Markdown line. Every word that is not a plain word goes into a code span.

    Titles and details are sentences with pieces of the scanned file in them: a style value, an
    attribute name, the target of a link. Escaping markup characters does not stop a renderer
    from turning a bare address into a link, so such a piece is shown as code and nothing in it
    is rendered. A sentence of ordinary words comes out as it went in. A number or a dash that
    opens a line would start a list, so there it is code as well: opens says the text starts a line.
    """
    words = safe(s).split(" ")
    out: list[str] = []
    odd: list[str] = []
    for i, word in enumerate(words + [""]):
        plain = bool(_WORD.fullmatch(word)) and not (opens and i == 0 and _OPENS_BLOCK.match(word))
        if (plain or i == len(words)) and odd:
            out.append(_code(" ".join(odd)))
            odd = []
        if i == len(words):
            break
        if plain or not word:
            out.append(word)
        else:
            odd.append(word)
    return " ".join(out)


def render_markdown(report: Report) -> str:
    out = [f"# subtext report for {_code(report.root)}", "", f"subtext {report.version}: {_summary(report)}.", ""]
    skipped = _skipped(report, _code)
    if skipped:
        out += [f"Not read: {skipped}.", ""]
    if report.errors:
        out += [_incomplete(report), ""]
    if not report.files:
        out += ["Nothing hidden was found. That is not proof that nothing is there; see the limits in the README.", ""]
    for fr in report.files:
        out += [f"## {_code(fr.path)}", "", f"Read as: {fr.kind.value}.", ""]
        for f in fr.findings:
            out.append(f"### {f.severity.value.upper()} {f.rule} line {f.where}: {_plain(f.title, opens=False)}")
            out.append("")
            if f.excerpt:
                out += [f"Hidden text, shown here as plain characters: {_code(f.excerpt)}", ""]
            if f.detail:
                out += [_plain(f.detail), ""]
            out += [f"Fix: {RULES[f.rule][1]}", ""]
    used = sorted({f.rule for f in report.findings})
    if used:
        out += ["## Rules in this report", "", "| Rule | What it flags |", "| --- | --- |"]
        out += [f"| {r} | {RULES[r][0]} |" for r in used]
        out.append("")
    return "\n".join(no_command(line) for line in out)
