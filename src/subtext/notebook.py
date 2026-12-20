"""Jupyter notebooks: Markdown cells and HTML output are shown rendered, so what is hidden in them is hidden.

A notebook is a JSON file. The character rules read it as one, with its escapes decoded.
This module takes out the parts a notebook viewer renders and gives them to the markup
rules: the Markdown cells, and output that is Markdown or HTML.
"""

from __future__ import annotations

import json
import re
from bisect import bisect_left, bisect_right

from .markup_rules import scan_markup
from .model import Finding, Kind

_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_NOTE = " The text is in a notebook, which shows Markdown cells and HTML output rendered."


def _parts(value: object) -> list[str]:
    """A source or output field is one string or a list of strings, most often one for each line."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


class _Where:
    """Finds the line of the file that a string of the parsed notebook was written on."""

    def __init__(self, raw: str):
        starts = [m.end() for m in re.finditer("\n", raw)]
        self._seen: dict[str, list[int]] = {}
        self._line: list[int] = []
        for i, m in enumerate(_STRING.finditer(raw)):
            try:
                value = json.loads(m.group(0))
            except ValueError:
                value = None
            self._line.append(bisect_right(starts, m.start()) + 1)
            if isinstance(value, str):
                self._seen.setdefault(value, []).append(i)

    def lines(self, parts: list[str], after: int) -> tuple[list[int], int]:
        """The file line of each part, searched in order from string number `after`. Also the last string used."""
        out: list[int] = []
        last = after
        for part in parts:
            found = self._seen.get(part, [])
            k = bisect_left(found, last)
            if k < len(found):
                last = found[k] + 1
                out.append(self._line[found[k]])
            else:
                out.append(out[-1] if out else self._line[min(last, len(self._line) - 1)] if self._line else 1)
        return out, last


def scan_notebook(path: str, kind: Kind, raw: str) -> list[Finding]:
    """ST006 to ST011 for the rendered parts of a notebook. Returns nothing for a file that is not one."""
    if raw.startswith("\ufeff"):
        raw = " " + raw[1:]  # a byte order mark is not JSON. A space is, and keeps every line and column where it was.
    try:
        book = json.loads(raw)
    except (ValueError, RecursionError):
        return []
    cells = book.get("cells") if isinstance(book, dict) else None
    if not isinstance(cells, list):
        return []
    where = _Where(raw)
    findings: list[Finding] = []
    cell_start = 0
    for cell in cells:
        if not isinstance(cell, dict):
            continue
        blocks: list[tuple[list[str], bool]] = []  # (strings, True for Markdown and False for HTML)
        if cell.get("cell_type") == "markdown":
            blocks.append((_parts(cell.get("source")), True))
        outputs = cell.get("outputs")
        for output in outputs if isinstance(outputs, list) else []:
            data = output.get("data") if isinstance(output, dict) else None
            if isinstance(data, dict):
                blocks.append((_parts(data.get("text/markdown")), True))
                blocks.append((_parts(data.get("text/html")), False))
        cell_end = cell_start
        for parts, markdown in blocks:
            if not parts:
                continue
            file_lines, used = where.lines(parts, cell_start)
            cell_end = max(cell_end, used)
            first = [1]  # the line of the block's text that each part starts on
            for part in parts[:-1]:
                first.append(first[-1] + part.count("\n"))
            for f in scan_markup(path, kind, "".join(parts), markdown=markdown, html=not markdown):
                f.line = file_lines[bisect_right(first, f.line) - 1]
                f.col = 0
                f.detail += _NOTE
                findings.append(f)
        cell_start = cell_end
    return findings
