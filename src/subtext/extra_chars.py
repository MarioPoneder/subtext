"""ST012 to ST014, and word splitters: characters that are visible in some places, blank in others, or not what they seem.

Every character in this file is written as a code point number, so the source holds
nothing unusual.
"""

from __future__ import annotations

import re
import unicodedata

from .cues import cues, describe
from .model import Finding, Severity
from .unicode_rules import _decode_binary
from .util import mostly_text, plural, visible


def _rng(a: int, b: int) -> str:
    return f"{chr(a)}-{chr(b)}"


_PUA = re.compile(f"[{_rng(0xE000, 0xF8FF)}{_rng(0xF0000, 0xFFFFD)}{_rng(0x100000, 0x10FFFD)}]{{4,}}")
_PUA_BASES = (0xE000, 0xF0000, 0x100000)
PUA_RUN = 16  # private use characters in a row before an unreadable run is reported

_SPACE_CLASS = (f"{chr(0xA0)}{chr(0x1680)}{_rng(0x2000, 0x200A)}{chr(0x202F)}{chr(0x205F)}{chr(0x3000)}{chr(0x2800)}")
_SPACES = re.compile(f"[{_SPACE_CLASS}]{{8,}}")
_BRAILLE = re.compile(f"[{_rng(0x2801, 0x28FF)}]")
TRAILING_RUN = 4  # spaces and tabs at the end of a line before the line counts as carrying bits

_SPLITTERS = {0xAD, 0x334, 0x335, 0x336, 0x337, 0x338}
_SPLITTER = re.compile("[" + "".join(chr(c) for c in sorted(_SPLITTERS)) + "]")
SPLIT_THRESHOLD = 4

# Cyrillic and Greek letters that look like Latin ones in most fonts, and the letter each one imitates.
_LOOKALIKE = {
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0443: "y", 0x0445: "x", 0x0456: "i",
    0x0458: "j", 0x0455: "s", 0x04BB: "h", 0x0501: "d", 0x051B: "q", 0x051D: "w", 0x0410: "A", 0x0412: "B",
    0x0415: "E", 0x041A: "K", 0x041C: "M", 0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0425: "X", 0x0423: "Y", 0x0406: "I", 0x0408: "J", 0x0405: "S",
    0x03BF: "o", 0x03B1: "a", 0x03BD: "v", 0x03C1: "p", 0x03B9: "i", 0x03BA: "k", 0x03C5: "u", 0x0391: "A",
    0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H", 0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N",
    0x039F: "O", 0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
}
_WORD = re.compile(r"[^\W\d_]{3,}")

# Letters in fancy dress: fullwidth, mathematical, circled, squared, superscript and the flag letters. A model
# reads them as plain letters. A person can read most of them too, and a search or a filter for the words cannot.
_STYLED_RANGES = ((0xFF01, 0xFF5E), (0x1D400, 0x1D7FF), (0x24B6, 0x24E9), (0x1F130, 0x1F149), (0x2070, 0x209C), (0x1D2C, 0x1D6A))
_LETTER_BLOCKS = ((0x1F150, "A"), (0x1F170, "A"), (0x1F1E6, "a"))  # negative circled, negative squared, regional indicators
STYLED_LETTERS = 8  # this many on a line before the line is read in plain letters


def _fold_table() -> dict[int, str]:
    table: dict[int, str] = {}
    for first, last in _STYLED_RANGES:
        for cp in range(first, last + 1):
            plain = unicodedata.normalize("NFKC", chr(cp))
            if len(plain) == 1 and plain.isascii() and plain.isprintable():
                table[cp] = plain
    for first, letter in _LETTER_BLOCKS:
        for i in range(26):
            table[first + i] = chr(ord(letter) + i)
    return table


_FOLD = _fold_table()
_STYLED = re.compile("[" + "".join(_rng(a, b) for a, b in _STYLED_RANGES + tuple((f, f + 25) for f, _l in _LETTER_BLOCKS)) + "]")
_HAS_LOOKALIKE = re.compile("[" + "".join(chr(c) for c in sorted(_LOOKALIKE)) + "]")


def _decode_pua(run: str) -> str:
    for base in _PUA_BASES:
        try:
            text = "".join(chr(ord(c) - base) for c in run)
        except ValueError:
            continue
        if all(ord(c) >= base for c in run) and mostly_text(text) and text.isascii():
            return text
    text = "".join(chr(ord(c) & 0xFF) for c in run)
    return text if mostly_text(text) and text.isascii() and text.isprintable() else ""


class ExtraScan:
    """Collects ST012 to ST014 for one file. Call line() for each line that is not plain ASCII, then finish()."""

    def __init__(self, path: str, code: bool):
        self.path = path
        self.code = code
        self.findings: list[Finding] = []
        self._lookalikes: list[tuple[int, str, str]] = []

    def line(self, no: int, text: str) -> None:
        for m in _PUA.finditer(text):
            run = m.group(0)
            decoded = _decode_pua(run)
            if decoded:
                found = cues(decoded)
                self.findings.append(Finding(
                    "ST012", Severity.CRITICAL, self.path, no, f"Hidden message in {len(run)} private use characters",
                    "Private use characters have no agreed meaning. Most fonts show nothing or a blank box, and a model "
                    "can still read the code points as text." + (f" The hidden text {describe(found)}." if found else ""),
                    visible(decoded), m.start() + 1, len(run),
                ))
            elif len(run) >= PUA_RUN:
                self.findings.append(Finding(
                    "ST012", Severity.MEDIUM, self.path, no, f"{len(run)} private use characters in a row",
                    "Private use characters show as icons in some fonts and as nothing in others. A run this long is "
                    "unusual. subtext could not read it as text.",
                    "", m.start() + 1, len(run),
                ))

        if not _BRAILLE.search(text):  # braille art is drawn with blank cells
            for m in _SPACES.finditer(text):
                run = m.group(0)
                kinds = set(run)
                if len(kinds) < 2:
                    if run[0] != chr(0x2800):
                        continue  # one kind of space, repeated: padding
                    self.findings.append(Finding(
                        "ST013", Severity.MEDIUM, self.path, no, f"{len(run)} braille blank characters in a row",
                        "A braille blank looks like a space and is not one, so tools that trim spaces leave it alone.",
                        "", m.start() + 1, len(run),
                    ))
                    continue
                decoded = _decode_binary(run)
                self.findings.append(Finding(
                    "ST013", Severity.CRITICAL if decoded else Severity.HIGH, self.path, no,
                    f"Hidden message in {len(run)} unusual spaces" if decoded
                    else f"{len(run)} unusual spaces of {len(kinds)} kinds in a row",
                    "Different kinds of space look the same and can stand for bits."
                    + ("" if decoded else " subtext could not decode this run, which does not mean it is empty."),
                    visible(decoded), m.start() + 1, len(run),
                ))

        hits = [m for m in _SPLITTER.finditer(text)
                if 0 < m.start() < len(text) - 1 and _wordish(text[m.start() - 1]) and _wordish(text[m.end()])]
        if len(hits) >= SPLIT_THRESHOLD:
            joined = _SPLITTER.sub("", text)
            found = cues(joined)
            self.findings.append(Finding(
                "ST003", Severity.HIGH if found else Severity.MEDIUM, self.path, no,
                f"{len(hits)} soft hyphens or overlay marks break up the words on one line",
                "They are invisible or nearly so, and they stop a filter or a search from matching the words. "
                "The line is shown with them removed." + (f" The text {describe(found)}." if found else ""),
                visible(joined), 0, len(hits),
            ))

        if len(_STYLED.findall(text)) >= STYLED_LETTERS:
            plain = text.translate(_FOLD)
            found = cues(plain)
            if found and not cues(text):
                loud = set(found) & {"override", "conceal", "covert", "exfil"}
                self.findings.append(Finding(
                    "ST014", Severity.HIGH if loud else Severity.MEDIUM, self.path, no,
                    "Styled letters spell an instruction for an agent",
                    "Fullwidth, mathematical, circled and flag letters are plain letters to a model, and a search or a "
                    f"filter for the words does not find them. The line is shown in plain letters. The text {describe(found)}.",
                    visible(plain),
                ))

        if _HAS_LOOKALIKE.search(text):
            for m in _WORD.finditer(text):
                word = m.group(0)
                odd = [c for c in word if not c.isascii()]
                if not odd or any(ord(c) not in _LOOKALIKE for c in odd) or sum(c.isascii() for c in word) < 2:
                    continue
                self._lookalikes.append((no, word, "".join(_LOOKALIKE.get(ord(c), c) for c in word)))

    def finish(self) -> list[Finding]:
        if self._lookalikes:
            seen: dict[str, None] = {}  # a dict keeps the order and finds a repeat at once
            for _no, word, plain in self._lookalikes:
                shown = "".join(c if c.isascii() else f"<U+{ord(c):04X}>" for c in word)
                seen[f"{shown} reads as {plain}"] = None
            words = list(seen)
            lines = sorted({no for no, _w, _p in self._lookalikes})
            self.findings.append(Finding(
                "ST014", Severity.HIGH if self.code else Severity.MEDIUM, self.path, lines[0],
                f"{plural(len(self._lookalikes), 'word')} with look-alike letters from another alphabet",
                "A Cyrillic or Greek letter inside a Latin word looks the same and is a different character, so two "
                "names that look identical are not, and a search for the word does not find it. "
                f"Lines: {', '.join(str(n) for n in lines[:8])}" + (f" and {len(lines) - 8} more" if len(lines) > 8 else "") + ".",
                "; ".join(words[:3]) + (f"; and {len(words) - 3} more" if len(words) > 3 else ""),
                0, len(self._lookalikes),
            ))
        return self.findings


def _wordish(ch: str) -> bool:
    return ch.isascii() and ch.isalnum()


def scan_trailing(path: str, text: str) -> list[Finding]:
    """ST013: bits written as spaces and tabs at the ends of lines."""
    runs: list[tuple[int, str]] = []
    for no, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        body = line.rstrip(" \t")
        run = line[len(body):]
        if len(run) >= TRAILING_RUN and body and " " in run and "\t" in run:
            runs.append((no, run))
    total = sum(len(r) for _no, r in runs)
    if not runs or (len(runs) < 4 and total < 16):
        return []
    decoded = ""
    for zero, one in ((" ", "\t"), ("\t", " ")):
        bits = "".join("0" if c == zero else "1" for _no, r in runs for c in r)
        usable = len(bits) - len(bits) % 8
        candidate = "".join(chr(int(bits[i:i + 8], 2)) for i in range(0, usable, 8))
        if len(candidate) >= 4 and mostly_text(candidate) and candidate.isascii() and candidate.isprintable():
            decoded = candidate
            break
    return [Finding(
        "ST013", Severity.CRITICAL if decoded else Severity.MEDIUM, path, runs[0][0],
        f"Hidden message in trailing spaces and tabs on {plural(len(runs), 'line')}" if decoded
        else f"Mixed trailing spaces and tabs on {plural(len(runs), 'line')}",
        "Spaces and tabs at the end of a line are invisible and can stand for bits."
        + ("" if decoded else " subtext could not read these as text. Sloppy editing looks the same."),
        visible(decoded), 0, total,
    )]

