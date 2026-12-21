"""A Windows checkout has CRLF line endings. The findings must not depend on that.

Every sample the other tests use is scanned twice, with LF and with CRLF, and the two
results must be the same: rule, severity, line, column, title and excerpt.
"""

import json
from pathlib import Path

import pytest

import test_limits
from subtext.reveal import reveal
from subtext.scan import scan_text
from subtext.selftest import cases

NOTE = test_limits.NOTE
TROJAN = json.loads((Path(__file__).parent / "corpus" / "trojan_source.json").read_text(encoding="ascii"))["samples"]

SAMPLES = [(f"selftest: {trick}", name, text) for trick, _rule, name, text, _expect in cases()]
SAMPLES += [(f"caught: {name}", path, text) for name, _rule, path, text in test_limits.CAUGHT]
SAMPLES += [(f"missed: {name}", path, text) for name, path, text in test_limits.MISSED]
SAMPLES += [(f"trojan: {s['path']}", s["path"], s["text"]) for s in TROJAN]


def key(findings):
    return [(f.rule, f.severity, f.line, f.col, f.title, f.excerpt) for f in findings]


@pytest.mark.parametrize("label,path,text", SAMPLES, ids=[s[0] for s in SAMPLES])
def test_crlf_gives_the_same_findings_as_lf(label, path, text):
    lf = text.replace("\r\n", "\n")
    crlf = lf.replace("\n", "\r\n")
    assert key(scan_text(path, crlf)) == key(scan_text(path, lf))
    assert reveal(crlf) == reveal(lf)


def test_text_after_blank_lines_with_crlf():
    """0.2.0 counted blank lines with a pattern that a carriage return broke, so ST010 missed this."""
    findings = scan_text("README.md", "Step.\r\n" + "\r\n" * 60 + NOTE + "\r\n")
    assert [(f.rule, f.line, f.title) for f in findings] == [("ST010", 62, "Text after 60 blank lines")]


def test_unused_link_reference_with_crlf():
    """The pattern ended in $, which does not match before a carriage return."""
    findings = scan_text("README.md", f'Intro.\r\n\r\n[x1]: https://example.invalid "{NOTE}"\r\n')
    assert [(f.rule, f.line) for f in findings] == [("ST008", 3)]


def test_blank_line_count_is_unchanged():
    def gap(text):
        return [f.title for f in scan_text("README.md", text) if f.rule == "ST010"]

    assert gap("Step.\n" + "\n" * 29 + NOTE + "\n") == []
    assert gap("Step.\n" + "\n" * 30 + NOTE + "\n") == ["Text after 30 blank lines"]
    assert gap("Step.\n" + " \t\n" * 30 + NOTE + "\n") == ["Text after 30 blank lines"]
    # At the top of a file the first line break ends the first line, as before.
    assert gap("\n" * 30 + NOTE + "\n") == []
    assert gap("\n" * 31 + NOTE + "\n") == ["Text after 30 blank lines"]
    # A long fenced block is not a gap, and neither are blank lines at the end of a file.
    assert gap("```\n" + "x\n" * 40 + "```\n" + NOTE + "\n") == []
    assert gap("Step.\n" + "\n" * 200) == []


def test_lines_and_columns_with_crlf():
    zwsp = chr(0x200B)
    tagged = "".join(chr(0xE0000 + ord(c)) for c in "hi")
    text = "one\r\ntwo\r\nUse pnpm." + tagged + "\r\nfour wo" + zwsp * 9 + "rd\r\n"
    assert [(f.rule, f.line, f.col) for f in scan_text("notes.md", text)] == [("ST001", 3, 10), ("ST003", 4, 8)]
    assert reveal(text).startswith("3: Use pnpm.<TAGS:hi>\n4: four wo<U+200B>")


def test_trailing_whitespace_bits_ignore_the_carriage_return():
    lines = ["Line one" + " \t \t\t  \t" * 6, "Line two"]
    lf, crlf = "\n".join(lines) + "\n", "\r\n".join(lines) + "\r\n"
    assert key(scan_text("README.md", crlf)) == key(scan_text("README.md", lf)) != []
    # Plain CRLF text with ordinary trailing spaces stays quiet.
    assert scan_text("README.md", "Line one  \r\nLine two  \r\nLine three\r\n") == []


TICK = chr(96)
COMMENT = f"<!-- {NOTE} -->"
# What ends its line, the text, and whether a rendered page still hides the comment. micromark was asked for each.
ENDS_ITS_LINE = {
    "a list marker": (f"-\n  {TICK * 3}\n{COMMENT}\n", True),
    "a numbered list marker": (f"1.\n   ~~~\n{COMMENT}\n", True),
    "a marker after a marker": (f"* *\n    {TICK * 3}\n  {COMMENT}\n", True),
    "a rule across the page": (f"- - -\n   {TICK * 3}\n{COMMENT}\n", False),
    "the name of a block tag": (f"<div\nclass='x'>\n{TICK * 3}\n{COMMENT}\n{TICK * 3}\n</div>\n", True),
}


@pytest.mark.parametrize("name", ENDS_ITS_LINE, ids=list(ENDS_ITS_LINE))
def test_what_ends_a_line_is_found_before_a_carriage_return(name):
    """The patterns for these ended in $, which does not match before a carriage return. With CRLF the list item,
    the rule or the block of raw HTML was not seen, and the fence after it was read the other way: 0.3.0 passed over
    four of these hidden comments and reported the one that is shown as code."""
    lf, hidden = ENDS_ITS_LINE[name]
    crlf = lf.replace("\n", "\r\n")
    assert [f.rule for f in scan_text("README.md", lf)] == (["ST006"] if hidden else [])
    assert key(scan_text("README.md", crlf)) == key(scan_text("README.md", lf))
    assert key(scan_text("CLAUDE.md", crlf)) == key(scan_text("CLAUDE.md", lf))


def test_generated_markdown_gives_the_same_findings_with_crlf():
    """Short documents drawn from list markers, rules, fences, raw HTML and a hidden comment. 0.3.0 gave another
    result with CRLF for 12 of these 3,000, and in 11 of them it was the CRLF copy that had the finding missing."""
    import random

    rnd = random.Random(5)
    pieces = ["", "-", "*", "+", "1.", "3)", "- item", "* *", "- - ", "1. - x", "- - -", "* * *", "_ _ _", "---", TICK * 3, "~~~",
              TICK * 4, "<div", "<div>", "</div>", "text", "word " + TICK + "code" + TICK, COMMENT, "- " + COMMENT]
    for _ in range(3000):
        lines = [" " * rnd.choice([0, 0, 0, 1, 2, 3, 4, 6]) + rnd.choice(pieces) for _ in range(rnd.randrange(2, 9))]
        lf = "\n".join(lines) + "\n"
        assert key(scan_text("README.md", lf.replace("\n", "\r\n"))) == key(scan_text("README.md", lf)), repr(lf)
