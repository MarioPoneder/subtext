"""Show the lines of a file that hold invisible characters, with those characters spelled out."""

from __future__ import annotations

import unicodedata

from .unicode_rules import _decode_tags, _is_tag
from .util import _printable, spell


def _hidden(ch: str) -> bool:
    """True for a character that is reason enough to show its line.

    Anything that does not draw: controls, format characters, private use, unassigned code
    points, lone surrogates, line and paragraph separators and the blank characters in util.
    An ordinary no-break or typographic space is not a reason by itself, since prose is full
    of them, but it is spelled out once the line is shown.
    """
    if ch in " \t" or _printable(ch):
        return False
    return unicodedata.category(ch) != "Zs"


def reveal(text: str) -> str:
    """Return each affected line as `number: text`, safe to print anywhere."""
    out: list[str] = []
    for no, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if no == 1 and line.startswith(chr(0xFEFF)):
            line = line[1:]
        if (line.isascii() and line.isprintable()) or not any(_hidden(ch) for ch in line):
            continue
        shown: list[str] = []
        tags = ""
        for ch in line:
            if _is_tag(ord(ch)):
                tags += ch
                continue
            if tags:
                shown.append(f"<TAGS:{_decode_tags(tags)}>")
                tags = ""
            shown.append(" " if ch == "\t" else ch if ch == " " or _printable(ch) else spell(ch))
        if tags:
            shown.append(f"<TAGS:{_decode_tags(tags)}>")
        out.append(f"{no}: " + "".join(shown))
    return "\n".join(out) + ("\n" if out else "")
