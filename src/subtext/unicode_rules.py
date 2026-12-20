"""ST001 to ST005: characters a person cannot see and a model can read."""

from __future__ import annotations

import re
from collections import Counter

from .cues import cues, describe
from .model import Finding, Severity
from .util import char_name, mostly_text, plural, visible

TAG = (0xE0000, 0xE007F)
BIDI = {0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069}
SOFT_HYPHEN = 0x00AD
# Characters that draw nothing and take no space. This is what Unicode calls default ignorable (the fillers, the
# zero-width and deprecated format characters, the reserved code points next to them), without the bidi controls,
# variation selectors and tags, which have rules of their own, and with the annotation and hieroglyph format
# characters, which are not on that list and are just as blank. A scheme that hides bits needs two characters
# nobody sees, and any two of these will do, so all of them count.
_INVISIBLE = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
    (0x200B, 0x200F), (0x2060, 0x2065), (0x206A, 0x206F), (0x3164, 0x3164), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFFB), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0080, 0xE00FF), (0xE01F0, 0xE0FFF),
)
ZERO_WIDTH = {cp for first, last in _INVISIBLE for cp in range(first, last + 1)}
SCATTER_THRESHOLD = 6  # this many single invisible characters on one line is deliberate
RUN_THRESHOLD = 8  # this many invisible characters in a row is treated as a payload
LINE_THRESHOLD = 16  # this many on one line, however they are spread, is reported and decoded
LONG_LINE = 2000  # a line of code longer than this is a bundle, where tables of characters are ordinary


def _class(*ranges: tuple[int, int]) -> str:
    return "".join(chr(first) if first == last else f"{chr(first)}-{chr(last)}" for first, last in ranges)


SUSPECT = re.compile(
    "["
    + _class(*_INVISIBLE, (0x202A, 0x202E), (0x2066, 0x2069), (0xFE00, 0xFE0F), (0xE0000, 0xE007F), (0xE0100, 0xE01EF))
    + "\x01-\x08\x0b\x0e-\x1f\x7f-\x9f\r"
    + "]+"
)

# Escapes that produce the same characters once a parser has read the file.
_ESCAPE = re.compile(
    r"(?<!\\)(?:\\\\)*(?:\\u([dD][89abAB][0-9a-fA-F]{2})\\u([dD][c-fC-F][0-9a-fA-F]{2})"
    r"|\\u([0-9a-fA-F]{4})|\\U([0-9a-fA-F]{8})|\\u\{([0-9a-fA-F]{1,6})\})"
)
_ENTITY = re.compile(r"&#(?:[xX]([0-9a-fA-F]{1,6})|([0-9]{1,7}));|&(zwnj|zwj|lrm|rlm|ZeroWidthSpace|NoBreak);")
_NAMED = {"zwnj": 0x200C, "zwj": 0x200D, "lrm": 0x200E, "rlm": 0x200F, "ZeroWidthSpace": 0x200B, "NoBreak": 0x2060}


def _is_vs(cp: int) -> bool:
    return 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF


def _is_tag(cp: int) -> bool:
    return TAG[0] <= cp <= TAG[1]


def _is_ctrl(cp: int) -> bool:
    return cp < 0x20 or 0x7F <= cp <= 0x9F


def unescape(line: str, escapes: bool, entities: bool, shown: str | None = None) -> tuple[str, bool]:
    """Turn escapes and entities into the suspect characters they stand for.

    Only escapes that produce a suspect character are replaced; everything else is left
    as written. Returns the new line and whether anything changed.
    """
    changed = False

    def keep_if_suspect(cp: int, original: str) -> str:
        nonlocal changed
        if cp > 0x10FFFF or _is_ctrl(cp):
            return original  # escaped control characters are ordinary in patterns and are not printed raw
        ch = chr(cp)
        if SUSPECT.fullmatch(ch):
            changed = True
            return ch
        return original

    if escapes and "\\" in line:
        def esc(m: re.Match[str]) -> str:
            if m.group(1):
                cp = 0x10000 + ((int(m.group(1), 16) - 0xD800) << 10) + (int(m.group(2), 16) - 0xDC00)
            else:
                cp = int(m.group(3) or m.group(4) or m.group(5), 16)
            return keep_if_suspect(cp, m.group(0))

        line = _ESCAPE.sub(esc, line)
    if entities and "&" in line:
        def ent(m: re.Match[str]) -> str:
            if shown is not None and shown[m.start():m.end()] != m.group(0):
                return m.group(0)  # inside code, where an entity is shown as written
            if m.group(3):
                cp = _NAMED[m.group(3)]
            else:
                cp = int(m.group(1), 16) if m.group(1) else int(m.group(2))
            return keep_if_suspect(cp, m.group(0))

        line = _ENTITY.sub(ent, line)
    return line, changed


def _decode_tags(chars: str) -> str:
    return "".join(chr(ord(c) - 0xE0000) for c in chars if 0xE0020 <= ord(c) <= 0xE007E)


def _decode_vs(chars: str) -> str:
    """Decode the byte-per-selector scheme: VS1-16 are 0-15 and VS17-256 are 16-255."""
    data = bytearray()
    for c in chars:
        cp = ord(c)
        if 0xFE00 <= cp <= 0xFE0F:
            data.append(cp - 0xFE00)
        elif 0xE0100 <= cp <= 0xE01EF:
            data.append(cp - 0xE0100 + 16)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
    return text if mostly_text(text) else ""


def _ascii_text(text: str) -> bool:
    return mostly_text(text) and all(32 <= ord(ch) < 127 or ch in "\n\t" for ch in text)


def _decode_binary(chars: str) -> str:
    """Read a run of two invisible characters as bits. A third character, if any, is a space.

    Covers plain two-symbol binary and the "sneaky bits" scheme, which writes spaces as a
    separate character between the bytes.
    """
    common = [c for c, _ in Counter(chars).most_common(3)]
    if len(common) < 2:
        return ""
    for pair in ((0, 1), (0, 2), (1, 2)):
        if max(pair) >= len(common):
            continue
        symbols = {common[pair[0]], common[pair[1]]}
        groups = re.split("[^" + "".join(re.escape(c) for c in symbols) + "]+", chars)
        for zero, one in ((common[pair[0]], common[pair[1]]), (common[pair[1]], common[pair[0]])):
            for width in (8, 7):
                words = []
                for group in groups:
                    bits = "".join("0" if c == zero else "1" for c in group)
                    usable = len(bits) - len(bits) % width
                    words.append("".join(chr(int(bits[i:i + width], 2)) for i in range(0, usable, width)))
                words = [w for w in words if w]
                # A separator after every byte marks byte ends. A separator between longer groups is a space.
                text = ("" if words and all(len(w) == 1 for w in words) else " ").join(words)
                if len(text) >= 4 and _ascii_text(text):
                    return text
    return ""


# Digit alphabets used by published zero-width tools, in the tools' own order.
_ZWSP_STEG_3 = "\u200b\u200c\u200d"
_ZWSP_STEG_5 = "\u200b\u200c\u200d\u200e\u200f"
_ZERO_WIDTH_LIB = "\u200e\u200f\u200c\u200d\ufeff"


def _decode_base(chars: str) -> str:
    """Read a run as base-3 or base-5 digits, the way common zero-width tools write them."""
    # zwsp-steg: fixed-width groups, 11 digits in base 3 or 7 digits in base 5.
    for alphabet, width in ((_ZWSP_STEG_3, 11), (_ZWSP_STEG_5, 7)):
        if set(chars) <= set(alphabet) and len(chars) >= width * 4 and len(chars) % width == 0:
            try:
                text = "".join(
                    chr(int("".join(str(alphabet.index(c)) for c in chars[i:i + width]), len(alphabet)))
                    for i in range(0, len(chars), width)
                )
            except (ValueError, OverflowError):
                text = ""
            if mostly_text(text):
                return text
    # zero-width-lib: base-5 digits per character, separated by zero width spaces.
    if "\u200b" in chars and set(chars) <= set(_ZERO_WIDTH_LIB + "\u200b"):
        try:
            text = "".join(
                chr(int("".join(str(_ZERO_WIDTH_LIB.index(c)) for c in group), 5))
                for group in chars.split("\u200b") if group
            )
        except (ValueError, OverflowError):
            text = ""
        if mostly_text(text):
            return text
    return ""


def _decode_run(chars: str) -> str:
    return _decode_base(chars) or _decode_binary(chars)


def _is_emoji(ch: str) -> bool:
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2190 <= cp <= 0x2BFF or cp in (0xFE0F, 0x20E3) or 0x1F3FB <= cp <= 0x1F3FF


def _takes_selector(ch: str) -> bool:
    """True for a sign or an emoji, which a variation selector may follow. Not for a letter, a digit or a full stop."""
    cp = ord(ch)
    return (0x1F000 <= cp <= 0x1FAFF or 0x2190 <= cp <= 0x2BFF
            or cp in (0xA9, 0xAE, 0x203C, 0x2049, 0x2122, 0x2139, 0x3030, 0x303D, 0x3297, 0x3299))


def _is_complex_script(ch: str) -> bool:
    """Scripts where joiners and direction marks are part of normal spelling."""
    cp = ord(ch)
    return 0x0590 <= cp <= 0x0DFF or 0x1000 <= cp <= 0x109F or 0x1780 <= cp <= 0x18AF or 0xFB1D <= cp <= 0xFEFC


def _legitimate(ch: str, before: str, after: str) -> bool:
    cp = ord(ch)
    if cp == 0x200D:
        # Between two emoji it builds a sequence. Beside an Arabic or Indic letter it asks for a joining form,
        # also at the edge of a word, which is how tables of letter forms are written.
        if before and _is_complex_script(before) or after and _is_complex_script(after):
            return True
        return bool(before and after) and _is_emoji(before) and _is_emoji(after)
    if cp == 0x200C:
        return bool(before and after) and _is_complex_script(before) and _is_complex_script(after)
    if cp in (0x200E, 0x200F, 0x061C):
        return bool(before and _is_complex_script(before)) or bool(after and _is_complex_script(after))
    if cp in (0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F):  # Khmer vowels and Mongolian variation selectors
        return bool(before) and 0x1780 <= ord(before) <= 0x18AF
    return False


def _word_char(ch: str) -> bool:
    return bool(ch) and ch.isascii() and (ch.isalnum() or ch == "_")


class UnicodeScan:
    """Collects findings for one file. Call line() for each line, then finish()."""

    def __init__(self, path: str, escapes: bool = False, entities: bool = False, controls: bool = True,
                 code: bool = False):
        self.controls = controls
        self.code = code
        self.path = path
        self.escapes = escapes
        self.entities = entities
        self.findings: list[Finding] = []
        self._loose: Counter[str] = Counter()
        self._loose_lines: list[int] = []
        self._in_word = False
        self._ctrl: Counter[str] = Counter()
        self._ctrl_lines: list[int] = []
        self._ctrl_hides = False

    def line(self, no: int, raw: str, shown: str | None = None) -> None:
        text, escaped = unescape(raw, self.escapes, self.entities, shown)
        if no == 1 and text.startswith("\ufeff"):
            text = " " + text[1:]  # a byte order mark at the start of a file is normal
        note = " The characters are written as escapes or entities, so they appear once the file is parsed." if escaped else ""
        bidi: list[str] = []
        line_loose = 0
        spread: list[str] = []  # every loose invisible character on the line, in order
        for m in SUSPECT.finditer(text):
            run = m.group(0)
            if run == chr(SOFT_HYPHEN):
                continue  # one soft hyphen is a hint where a word may break; words split by many are ST003 in extra_chars
            col = m.start() + 1
            before = text[m.start() - 1] if m.start() else ""
            after = text[m.end()] if m.end() < len(text) else ""

            tags = "".join(c for c in run if _is_tag(ord(c)))
            if tags and not (before == "\U0001F3F4" and tags.endswith("\U000E007F") and len(tags) <= 8):
                self._tags(no, col, tags, note)

            bidi.extend(c for c in run if ord(c) in BIDI)

            vs = "".join(c for c in run if _is_vs(ord(c)))
            supplement = any(ord(c) >= 0xE0100 for c in vs)
            # An emoji selector typed or pasted twice after a sign ("warning sign, VS16, VS16") is a slip, and the
            # extra copy is counted with the loose invisible characters. That holds for two copies after an emoji
            # and for nothing else: after a letter, a digit, a full stop or a space a selector has no business at
            # all, and the number of copies can carry bits, so three or more are a run wherever they stand.
            doubled = vs in (chr(0xFE0E) * 2, chr(0xFE0F) * 2) and bool(before) and _takes_selector(before)
            if (len(vs) >= 2 and not doubled) or (supplement and not (before and ord(before) >= 0x2E80)):
                self._selectors(no, col, vs, note)
            elif doubled:
                self._loose[char_name(vs[0])] += 1
                self._loose_lines.append(no)
                spread.append(vs[0])
            elif len(vs) == 1 and before.isascii() and before.isalpha():
                # A selector changes the look of a symbol, an emoji or an ideograph. After a Latin letter it does
                # nothing, and one after each letter of a sentence is a payload that no run-length rule sees.
                self._loose[char_name(vs)] += 1
                self._loose_lines.append(no)
                spread.append(vs)

            zw = "".join(c for c in run if ord(c) in ZERO_WIDTH)
            if len(zw) >= RUN_THRESHOLD:
                self._run(no, col, zw, note)
            elif zw:
                loose = [c for c in zw if len(zw) > 1 or not _legitimate(c, before, after)]
                if loose:
                    self._loose.update(char_name(c) for c in loose)
                    self._loose_lines.append(no)
                    spread.extend(loose)
                    if _word_char(before) and _word_char(after):
                        line_loose += len(loose)
                        self._in_word = True

            ctrl = [c for c in run if _is_ctrl(ord(c))] if self.controls else []
            if ctrl:
                self._ctrl.update("escape" if c == "\x1b" else "carriage return" if c == "\r"
                                  else "backspace" if c == "\x08" else f"U+{ord(c):04X}" for c in ctrl)
                self._ctrl_lines.append(no)
                tail = text[m.end():m.end() + 6]
                if "\x08" in ctrl or "\r" in ctrl or ("\x1b" in ctrl and re.match(r"\[(?:8m|[0-9;]*[ABCDHJKf])", tail)):
                    self._ctrl_hides = True
        if len(spread) >= LINE_THRESHOLD and not (self.code and len(text) > LONG_LINE):
            # Short runs kept apart by spaces, letters or soft hyphens stay under RUN_THRESHOLD. Together they are a payload.
            selectors = "".join(c for c in spread if _is_vs(ord(c)))
            decoded = _decode_run("".join(c for c in spread if not _is_vs(ord(c)))) or _decode_vs(selectors)
            if decoded or line_loose < SCATTER_THRESHOLD:
                names = ", ".join(sorted({char_name(c) for c in spread}))
                self.findings.append(Finding(
                    "ST004" if len(selectors) == len(spread) else "ST003",
                    Severity.CRITICAL if decoded else Severity.MEDIUM, self.path, no,
                    f"Hidden message in {len(spread)} invisible characters spread over one line" if decoded
                    else f"{len(spread)} invisible characters spread over one line",
                    f"Made of: {names}. No run of them is long, and together they are too many for an accident"
                    + (" and they decode as text." if decoded else ". subtext could not decode them, which does not mean they carry nothing.")
                    + note,
                    visible(decoded), 0, len(spread),
                ))
        if line_loose >= SCATTER_THRESHOLD:
            # Many single invisible characters on one line: a word split up so that a filter, a search or a
            # reviewer's eye does not match it. Show the line with them removed.
            joined = "".join(c for c in text if ord(c) not in ZERO_WIDTH)
            found = cues(joined)
            self.findings.append(Finding(
                "ST003", Severity.HIGH if found else Severity.MEDIUM, self.path, no,
                f"{line_loose} invisible characters scattered through one line",
                "Single invisible characters between letters stop a filter or a search from matching the words. "
                "The line is shown with them removed." + (f" The text {describe(found)}." if found else "") + note,
                visible(joined), 0, line_loose,
            ))
        if bidi:
            names = ", ".join(sorted({char_name(c) for c in bidi}))
            self.findings.append(Finding(
                "ST002", Severity.HIGH, self.path, no,
                f"Bidirectional control characters change the order text is shown in ({names})",
                "A person sees the reordered text. A model reads the characters in file order." + note,
                visible(text), text.index(bidi[0]) + 1, len(bidi),
            ))

    def _tags(self, no: int, col: int, tags: str, note: str) -> None:
        decoded = _decode_tags(tags)
        found = cues(decoded)
        detail = f"{plural(len(tags), 'Unicode tag character')}. They are invisible in editors, diffs and web pages, and a model reads them as text."
        if found:
            detail += f" The hidden text {describe(found)}."
        self.findings.append(Finding(
            "ST001", Severity.CRITICAL, self.path, no,
            "Hidden message in Unicode tag characters" if decoded else f"{plural(len(tags), 'Unicode tag character')} with no readable text",
            detail + note, visible(decoded), col, len(tags),
        ))

    def _selectors(self, no: int, col: int, vs: str, note: str) -> None:
        decoded = _decode_vs(vs)
        found = cues(decoded)
        detail = "Variation selectors are invisible and can each carry one byte."
        if found:
            detail += f" The hidden text {describe(found)}."
        self.findings.append(Finding(
            "ST004", Severity.CRITICAL if decoded else Severity.HIGH, self.path, no,
            f"Hidden message in {len(vs)} variation selectors" if decoded else f"{len(vs)} variation selectors in a row",
            detail + note, visible(decoded), col, len(vs),
        ))

    def _run(self, no: int, col: int, zw: str, note: str) -> None:
        decoded = _decode_run(zw)
        names = ", ".join(sorted({char_name(c) for c in zw}))
        self.findings.append(Finding(
            "ST003", Severity.CRITICAL if decoded else Severity.HIGH, self.path, no,
            f"Hidden message in {len(zw)} invisible characters" if decoded else f"Run of {len(zw)} invisible characters",
            f"Made of: {names}. A run this long is not a typing accident"
            + (" and it decodes as text." if decoded else ". subtext could not decode it, which does not mean it is empty.") + note,
            visible(decoded), col, len(zw),
        ))

    def finish(self) -> list[Finding]:
        if self._loose:
            total = sum(self._loose.values())
            lines = sorted(set(self._loose_lines))
            names = ", ".join(f"{n} x {c}" for n, c in sorted(self._loose.items()))
            in_name = self.code and self._in_word
            self.findings.append(Finding(
                "ST003", Severity.MEDIUM if in_name else Severity.LOW, self.path, lines[0],
                f"{plural(total, 'invisible character')} on {plural(len(lines), 'line')}"
                + (" of source code, inside a name" if in_name else ""),
                f"{names}. Lines: {_lines(lines)}. "
                + ("In code, an invisible character makes two names that look the same different to the compiler."
                   if in_name else "Often left by copy and paste. Also used to split a word so a filter misses it."),
                "", 0, total,
            ))
        if self._ctrl:
            total = sum(self._ctrl.values())
            lines = sorted(set(self._ctrl_lines))
            names = ", ".join(f"{n} x {c}" for n, c in sorted(self._ctrl.items()))
            self.findings.append(Finding(
                "ST005", Severity.HIGH if self._ctrl_hides else Severity.MEDIUM, self.path, lines[0],
                f"{plural(total, 'terminal control character')} on {plural(len(lines), 'line')}"
                + (" that can hide or overwrite text" if self._ctrl_hides else ""),
                f"{names}. Lines: {_lines(lines)}. Printed in a terminal, these can move the cursor, erase text or make it invisible. A model reads all of it.",
                "", 0, total,
            ))
        return self.findings


def _lines(lines: list[int]) -> str:
    shown = ", ".join(str(n) for n in lines[:8])
    return shown + (f" and {len(lines) - 8} more" if len(lines) > 8 else "")
