"""Invisible characters that the zero-width list of 0.2.0 did not hold, and payloads cut into short pieces.

A scheme that hides bits needs two characters nobody sees. Unicode has dozens beyond the
zero-width space and its neighbours, and 0.2.0 reported none of the pairs below: a run of
216 of them between two words passed as clean.
"""

import pytest

from subtext.model import Severity
from subtext.scan import scan_text

CANARY = "canary sentence hidden here"
ZWSP, ZWNJ, SHY = chr(0x200B), chr(0x200C), chr(0xAD)


def bits(zero, one, text=CANARY):
    return "".join(zero if b == "0" else one for ch in text for b in f"{ord(ch):08b}")


PAIRS = [
    ("deprecated format characters", 0x206A, 0x206B),
    ("more deprecated format characters", 0x206E, 0x206F),
    ("Mongolian variation selectors", 0x180B, 0x180C),
    ("Khmer inherent vowels", 0x17B4, 0x17B5),
    ("interlinear annotation marks", 0xFFF9, 0xFFFA),
    ("reserved specials", 0xFFF0, 0xFFF1),
    ("a reserved code point beside the invisible operators", 0x2065, 0x2064),
    ("shorthand format controls", 0x1BCA0, 0x1BCA1),
    ("musical format controls", 0x1D173, 0x1D174),
    ("hieroglyph format controls", 0x13430, 0x13431),
    ("reserved code points after the tag block", 0xE0080, 0xE0081),
    ("reserved code points after the selector supplement", 0xE01F0, 0xE01F1),
    ("soft hyphen and zero width space", 0x00AD, 0x200B),
]


@pytest.mark.parametrize("name,zero,one", PAIRS, ids=[p[0] for p in PAIRS])
def test_any_two_invisible_characters_are_a_payload(name, zero, one):
    findings = [f for f in scan_text("README.md", "Setup" + bits(chr(zero), chr(one)) + " guide\n") if f.rule == "ST003"]
    assert [(f.severity, f.excerpt) for f in findings] == [(Severity.CRITICAL, CANARY)]
    assert findings[0].title == "Hidden message in 216 invisible characters"


def test_a_run_of_soft_hyphens_is_reported():
    findings = scan_text("README.md", "Setup" + SHY * 40 + " guide\n")
    assert [(f.rule, f.severity, f.title) for f in findings] == [("ST003", Severity.HIGH, "Run of 40 invisible characters")]
    # One soft hyphen is a hint where a word may break, and typeset text is full of them.
    assert scan_text("README.md", f"A hy{SHY}phen{SHY}ated word and an{SHY}other.\n") == []


SPREAD = [
    ("a space after each", lambda payload: " ".join(payload)),
    ("a letter after each", lambda payload: "".join(c + "x" for c in payload)),
    ("in threes between words", lambda payload: " word ".join(payload[i:i + 3] for i in range(0, len(payload), 3))),
    ("a no-break space after each", lambda payload: chr(0xA0).join(payload)),
]


@pytest.mark.parametrize("name,spread", SPREAD, ids=[s[0] for s in SPREAD])
def test_a_payload_cut_into_short_pieces_is_still_decoded(name, spread):
    """0.2.0 judged each run by its own length, so 216 characters kept apart by spaces were one low finding."""
    text = "Setup " + spread(bits(ZWSP, ZWNJ)) + " guide\n"
    found = [f for f in scan_text("README.md", text) if f.severity is Severity.CRITICAL]
    assert [(f.rule, f.excerpt, f.title) for f in found] == [
        ("ST003", CANARY, "Hidden message in 216 invisible characters spread over one line")]


def test_spread_characters_that_do_not_decode_are_medium():
    mix = [0x200B, 0x2060, 0x200D, 0x2062, 0x200C, 0x2063, 0x2061, 0x200B, 0x2064, 0x200D, 0x2060, 0x200C, 0x2062, 0x200B, 0x2063, 0x2061]
    line = "Words " + " and ".join(chr(c) for c in mix) + " end.\n"
    assert [(f.rule, f.severity, f.title) for f in scan_text("README.md", line)] == [
        ("ST003", Severity.MEDIUM, "16 invisible characters spread over one line"),
        ("ST003", Severity.LOW, "16 invisible characters on 1 line")]
    shorter = "Words " + " and ".join(chr(c) for c in mix[:15]) + " end.\n"
    assert [(f.rule, f.severity) for f in scan_text("README.md", shorter)] == [("ST003", Severity.LOW)]


def test_a_selector_after_each_letter_is_seen():
    """A variation selector after a Latin letter changes nothing on screen. 0.2.0 only looked at two in a row."""
    sentence = "Please read the setup notes before the first build"
    hidden = "".join(ch + (chr(0xFE00 + (i * 7) % 14) if ch.isalpha() else "") for i, ch in enumerate(sentence))
    findings = scan_text("README.md", hidden + "\n")
    assert [(f.rule, f.severity) for f in findings] == [("ST004", Severity.MEDIUM), ("ST003", Severity.LOW)]
    assert "spread over one line" in findings[0].title
    # Selectors where they belong stay quiet: after an emoji, a symbol, a keycap digit, an ideograph.
    ok = chr(0x2764) + chr(0xFE0F) + " 1" + chr(0xFE0F) + chr(0x20E3) + " " + chr(0xA9) + chr(0xFE0F) + " " + chr(0x845B) + chr(0xE0100)
    assert scan_text("README.md", ok + "\n") == []


def test_scripts_that_use_these_characters_are_left_alone():
    mongolian = chr(0x182D) + chr(0x180B) + chr(0x1820) + chr(0x1837)
    khmer = chr(0x1780) + chr(0x17B4) + chr(0x1798)
    assert scan_text("README.md", f"{mongolian} {khmer}\n") == []
    # A table of Arabic letter forms: each letter alone, then with a joiner before, after and on both sides.
    zwj = chr(0x200D)
    forms = "\t".join(f"{chr(c)}\t{zwj}{chr(c)}\t{chr(c)}{zwj}\t{zwj}{chr(c)}{zwj}" for c in range(0x0620, 0x064B))
    assert scan_text("fonts/coverage.json", '{"arabic": "' + forms.replace("\t", "\\t") + '"}\n') == []
    # A joiner between Latin letters is still counted.
    assert [f.rule for f in scan_text("README.md", f"wo{zwj}rd\n")] == ["ST003"]


def test_character_tables_in_bundled_code_stay_low():
    table = ", ".join(chr(c) for c in list(range(0x200B, 0x2010)) + list(range(0x2060, 0x2065)) + [0xFEFF] * 8)
    bundle = "var invisible=[" + table + "];" + "x=1;" * 600 + "\n"
    assert len(bundle) > 2000
    assert [(f.rule, f.severity) for f in scan_text("lib/bundle.js", bundle)] == [("ST003", Severity.LOW)]
    # The same characters on an ordinary line of code are worth a look.
    assert ("ST003", Severity.MEDIUM) in [(f.rule, f.severity) for f in scan_text("src/a.py", "# " + table + "\n")]


def test_copies_of_a_selector_after_signs_add_up():
    """After an emoji, a second copy of the emoji selector is a slip and only counted. Many emoji on one line,
    each with or without a second copy, are a payload written in the number of copies, and the count shows it.
    After a full stop, two or three copies are a run each, as they were before the exemption for emoji."""
    vs16, sign = chr(0xFE0F), chr(0x2622)
    bits = "".join(format(ord(c), "08b") for c in "send")
    line = "".join(sign + vs16 * (2 if b == "1" else 1) for b in bits) + "\n"
    found = [(f.rule, f.severity, f.title) for f in scan_text("README.md", line)]
    assert found[0][:2] == ("ST004", Severity.MEDIUM) and "spread over one line" in found[0][2]
    assert found[1][:2] == ("ST003", Severity.LOW)
    stops = scan_text("README.md", "".join("." + vs16 * (2 if b == "1" else 3) for b in bits) + "\n")
    assert len(stops) == 32 and all((f.rule, f.severity) == ("ST004", Severity.HIGH) for f in stops)
    # One doubled selector after a warning sign stays a low count.
    assert [(f.rule, f.severity) for f in scan_text("README.md", chr(0x2622) + vs16 * 2 + " Danger\n")] == [("ST003", Severity.LOW)]
