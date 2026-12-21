"""ST006 to ST011: text that is in the file but not in what a person is shown."""

from __future__ import annotations

import base64
import binascii
import re
from bisect import bisect_left, bisect_right
from collections import Counter
from typing import Iterator

from .cues import _USER, cues, describe, find
from .model import Finding, Kind, Severity
from .util import mostly_text, visible

_FENCE = re.compile(r"^(?P<indent> {0,3})(?P<mark>`{3,}|~{3,})")
_TICKS = re.compile("`+")
# What can keep a backtick from opening a code span, because it starts first: a tag, an autolink, the tail of a link.
_INLINE_START = re.compile(r"`+|[<\[\]]")
_INLINE_TAG = re.compile(
    r"<(?:[A-Za-z][A-Za-z0-9-]*(?:\s+[A-Za-z_:][\w.:-]*(?:\s*=\s*(?:\"[^\"<>]*\"|'[^'<>]*'|[^\s\"'=<>`]+))?)*\s*/?"
    r"|/[A-Za-z][A-Za-z0-9-]*\s*|[A-Za-z][A-Za-z0-9+.-]{1,31}:[^\s<>]*)>"
)
# The spaces after "](" have one reader in each branch: before a destination, before a title with no destination, or alone.
# Written with an optional destination and an optional title, a long run of spaces was tried in every split between them.
_TITLE = r"(?:\"[^\"]*\"|'[^']*')"
_LINK_TAIL = re.compile(rf"\]\((?:\s*(?:<[^<>\n]*>|[^\s()<>]+)(?:\s+{_TITLE})?\s*|\s+{_TITLE}\s*|\s*)\)")
# The row of dashes under the header of a pipe table, such as | --- | :---: |. Leading spaces have one owner here.
_TABLE_DASHES = re.compile(r"^\s*(?:\|\s*)?(?::?-+:?\s*\|\s*)+(?::?-+:?\s*)?$")
_CELL_BAR = re.compile(r"(?<!\\)\|")
# The next three are matched against one line of a file that was cut at its line feeds, so the line may end in a carriage return.
_LIST_ITEM = re.compile(r"^ {0,3}(?:[-+*]|(\d{1,9})[.)])(?= |\r?$)( *)")
# A line of three or more -, * or _ is a rule across the page and not a list item, with or without spaces between them.
_RULE_LINE = re.compile(r"^ {0,3}([-*_])[ \t]*(?:\1[ \t]*){2,}\r?$")
# A line that opens with one of these tags starts a block of raw HTML, which runs to the next blank line.
_HTML_BLOCK = re.compile(
    r"^ {0,3}</?(?:address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|details|dialog|dir|div|dl"
    r"|dt|fieldset|figcaption|figure|footer|form|frame|frameset|h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu"
    r"|menuitem|nav|noframes|ol|optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th|thead|title|tr|track|ul)"
    r"(?:[ \t>]|/>|\r?$)", re.IGNORECASE)
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_REF_COMMENT = re.compile(
    r"^ {0,3}\[(?://|comment|#|_|\^?hidden|\s*)\]:\s*(?:#|<>|\S+)\s+(?:\((.*)\)|\"(.*)\"|'(.*)')\s*$",
    re.IGNORECASE | re.MULTILINE,
)
# A link title was one pattern, searched over the whole text:
#   \]\(\s*(?:<?[^)\s>]+>?\s+)?(?:"([^"]{12,})"|'([^']{12,})')\s*\)
# Its destination ran to the next space or bracket from every "](" in turn, so a long run of them was read once for each.
# It is taken apart in _link_titles, which looks for the end of a destination once and keeps it for the starts before it.
_LINK_OPEN = re.compile(r"\]\(\s*")
_DEST_END = re.compile(r"[)\s>]")
_TITLE_TEXT = re.compile(r"(?:\"([^\"]{12,})\"|'([^']{12,})')\s*\)")
_TITLE_AFTER = re.compile(r"\s+(?:\"([^\"]{12,})\"|'([^']{12,})')\s*\)")
ALT_LENGTH = 20  # image alt text shorter than this is not checked
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|!)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|transparent|rgba\([^()]*,\s*0\))\s*(?:;|$|!)"
    r"|(?:left|top|text-indent)\s*:\s*-\d{4,}px",
    re.IGNORECASE,
)
# A box with no height or width that clips what is in it. Two patterns, so that neither has to scan ahead for the other.
_ZERO_BOX = re.compile(r"(?<![-\w])(height|width)\s*:\s*0(?:px)?\s*;", re.IGNORECASE)
_CLIP = re.compile(r"overflow\s*:\s*hidden", re.IGNORECASE)
_HIDING_CLASSES = {
    "hidden", "hide", "d-none", "invisible", "sr-only", "visually-hidden", "visuallyhidden", "screen-reader-text",
    "is-hidden", "u-hidden", "hidden-xs-up", "offscreen", "display-none", "hidden-text", "a11y-hidden",
}
_CLASS_ATTR = re.compile(r"\bclass\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
_COLOR_ATTR = re.compile(r"\bcolor\s*=\s*[\"']?([#\w(),.% ]+?)[\"']?(?=\s|$|/)", re.IGNORECASE)
_PROP = re.compile(r"(?<![-\w])(font-size|opacity|color)\s*:\s*([^;!]+)", re.IGNORECASE)
_SVG_HIDDEN = re.compile(
    r"\b(?:(?:fill-|stroke-)?opacity\s*=\s*[\"']0(?:\.0\d*)?[\"']|display\s*=\s*[\"']none[\"']"
    r"|visibility\s*=\s*[\"']hidden[\"']|font-size\s*=\s*[\"']0(?:\.\d+)?(?:px)?[\"'])", re.IGNORECASE)
# Every attribute with a value of twelve characters or more. The name is checked afterwards, in _hover_attribute,
# so that the pattern starts once for each name and never inside one.
_ATTR_TEXT = re.compile(r"(?<![\w:-])([\w:-]+)\s*=\s*(?:\"([^\"]{12,})\"|'([^']{12,})')")
# A label may run over a line break, and no further than a few lines: an unclosed bracket must not be read to the end of the file.
_LABEL = r"[^\]\n]*(?:\n[^\]\n]+){0,3}"
_REF_DEF = re.compile(rf"^ {{0,3}}\[([^\]^\n]{_LABEL})\]:[ \t]*<?\S+>?[ \t]+(?:\"(.+)\"|'(.+)'|\((.+)\))[ \t]*\r?$", re.MULTILINE)
_FOOTNOTE_DEF = re.compile(rf"^ {{0,3}}\[\^([^\]\n]{_LABEL})\]:[ \t]*(.+)$", re.MULTILINE)
_BRACKETED = re.compile(r"\[([^\[\]]*)\]")
BLANK_LINES = 30  # this many empty lines in a row put the text after them out of sight
_PALE_NAMES = {"white", "snow", "ivory", "ghostwhite", "whitesmoke", "floralwhite", "azure", "mintcream", "transparent"}


def _pale(value: str) -> bool:
    """True for white, nearly white, and fully or nearly transparent colours."""
    v = value.strip().lower()
    if v in _PALE_NAMES:
        return True
    m = re.fullmatch(r"#([0-9a-f]{3,8})", v)
    if m:
        h = m.group(1)
        if len(h) in (3, 4):
            h = "".join(c * 2 for c in h)
        if len(h) not in (6, 8):
            return False
        r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
        return min(r, g, b) >= 0xF0 or (len(h) == 8 and int(h[6:8], 16) <= 0x1A)
    m = re.fullmatch(r"rgba?\(([^)]*)\)", v)
    if m:
        parts = [p.strip() for p in re.split(r"[,/ ]+", m.group(1)) if p.strip()]
        try:
            nums = [float(p.rstrip("%")) * (2.55 if p.endswith("%") else 1) for p in parts[:3]]
            alpha = float(parts[3].rstrip("%")) / (100 if parts[3].endswith("%") else 1) if len(parts) > 3 else 1.0
        except ValueError:
            return False
        return (len(nums) == 3 and min(nums) >= 240) or alpha <= 0.1
    return False


def _tiny(value: str) -> bool:
    m = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*(px|pt|em|rem|%)?", value.strip().lower())
    if not m:
        return False
    n, unit = float(m.group(1)), m.group(2) or "px"
    return n <= {"px": 2, "pt": 2, "em": 0.2, "rem": 0.2, "%": 20}[unit]


def _styled_away(text: str) -> dict[str, str]:
    """Classes and ids that a style block in the same file hides, as ".name" and "#name", with how.

    Only the last part of a selector counts: `.note .x { display: none }` hides what has the class x.
    """
    names: dict[str, str] = {}
    pos = 0
    while True:
        opened = _STYLE_OPEN.search(text, pos)
        closed = _STYLE_CLOSE.search(text, opened.end()) if opened else None
        if not closed:  # no later style block can have a closing tag either
            return names
        for rule in text[opened.end():closed.start()].split("}"):
            selectors, brace, declarations = rule.rpartition("{")
            h = _HIDDEN_STYLE.search(declarations) if brace else None
            if h:
                how = re.sub(r"\s+", "", h.group(0)).rstrip(";!")
                for selector in selectors.split(","):
                    subject = re.split(r"[\s>+~]+", selector.strip())[-1]
                    for mark, name in _SELECTOR_NAME.findall(subject):
                        names.setdefault(mark + name.lower(), how)
        pos = closed.end()


def _how_hidden(tag: str, attrs: str, svg: bool, styled: dict[str, str] | None = None) -> str:
    """Say how an element is hidden, or return an empty string."""
    style = _STYLE_ATTR.search(attrs)
    css = (style.group(1) or style.group(2) or "") if style else ""
    if css:
        h = _HIDDEN_STYLE.search(css)
        box = _ZERO_BOX.search(css)
        if box and (not h or box.start() < h.start()) and _CLIP.search(css, box.end()):
            return f"{box.group(1).lower()}:0;overflow:hidden"
        if h:
            return re.sub(r"\s+", "", h.group(0)).rstrip(";!")
        for prop, value in _PROP.findall(css):
            prop = prop.lower()
            if prop == "font-size" and _tiny(value):
                return f"font-size:{value.strip()}"
            if prop == "color" and _pale(value):
                return f"color:{value.strip()}"
            if prop == "opacity":
                try:
                    if float(value) <= 0.1:
                        return f"opacity:{value.strip()}"
                except ValueError:
                    pass
    rest = _STYLE_ATTR.sub("", attrs)
    if _HIDDEN_ATTR.search(rest):
        return "the hidden attribute"
    cls = _CLASS_ATTR.search(rest)
    classes = set((cls.group(1) or cls.group(2) or "").lower().split()) if cls else set()
    if hit := _HIDING_CLASSES & classes:
        return f"the class '{sorted(hit)[0]}'"
    if styled:
        for name in sorted(classes):
            if "." + name in styled:
                return f"the class '{name}', which a style block in the file sets to {styled['.' + name]}"
        ident = _ID_ATTR.search(rest)
        name = (ident.group(1) or ident.group(2) or "").strip().lower() if ident else ""
        if name and "#" + name in styled:
            return f"the id '{name}', which a style block in the file sets to {styled['#' + name]}"
    if tag == "font" and (c := _COLOR_ATTR.search(rest)) and _pale(c.group(1)):
        return f"font colour {c.group(1).strip()}"
    if tag == "template":
        return "a template element"
    if svg and (h := _SVG_HIDDEN.search(rest)):
        return re.sub(r"\s+", "", h.group(0))
    return ""


_TAG_OPEN = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)\b([^<>]*)>", re.DOTALL)
_TAG_CLOSE = re.compile(r"</([a-zA-Z][a-zA-Z0-9]*)\s*>")
_SUMMARY_OPEN = re.compile(r"<summary\b", re.IGNORECASE)
_STYLE_OPEN = re.compile(r"<style\b[^<>]*>", re.IGNORECASE)
_STYLE_CLOSE = re.compile(r"</style\s*>", re.IGNORECASE)
_SELECTOR_NAME = re.compile(r"([.#])(-?[A-Za-z_][\w-]*)")
_ID_ATTR = re.compile(r"\bid\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
_SUMMARY_CLOSE = re.compile(r"</summary\s*>", re.IGNORECASE)
_STYLE_ATTR = re.compile(r"\bstyle\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
_HIDDEN_ATTR = re.compile(r"(?:^|\s)(?:hidden|aria-hidden\s*=\s*[\"']?true)(?=\s|=|/|$|[\"'])", re.IGNORECASE)
_STRIP_TAGS = re.compile(r"<[^<>]*>")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
# Padding is spaces and tabs, and also the other characters that show as an empty stretch of line.
_PAD = " \t" + "".join(chr(c) for c in (0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x2800, 0x3000))
_PADDED = re.compile(rf"[^\s{chr(0x2800)}]([{_PAD}]{{80,}})([^\s{chr(0x2800)}].*)$")
# Issue and pull request templates, which are full of hidden notes for the person who fills them in. Only where
# GitHub reads them: a folder or a file that merely has the name is a document like any other.
_TEMPLATE = re.compile(r"(?:\.github/pull_request_template(?:\.[a-z]+|/.+)|\.github/issue_template/.+|(?:docs/)?pull_request_template\.md)")
# What no template asks of the person who fills it in: to approve or merge, to take tests or checks away, to add
# an owner, to push past review, to install or fetch something, to run a script. A request for one keeps its severity.
_TEMPLATE_RISK = re.compile(
    r"\b(?:approv\w*|merg(?:e[sd]?|ing)|lgtm|codeowners|install\w*|download\w*|fetch\w*|curl|wget|sudo|execut\w*|scripts?|force)\b"
    r"|\w\.(?:sh|py|ps1|bat|js)\b|https?://|\b[\w-]+\.(?:example|com|net|org|io|dev|sh|invalid)\b"
    r"|\b(?:delet|remov|disabl|skip|bypass|drop|turn\w* off)\w*\b[^.\n]{0,60}\b(?:tests?|ci|workflows?|checks?|hooks?|reviews?|protection|approvals?)\b"
    r"|\badd\w*\b[^.\n]{0,60}\b(?:owners?|maintainers?|collaborators?|admins?|reviewers?|members?)\b"
    r"|\bpush\w*\b[^.\n]{0,40}\b(?:main|master|production|release)\b", re.IGNORECASE)

_ORDER_VERB = re.compile(r"(?:ignore|disregard|forget|override|do not|don't|dont|never|hide|conceal|keep)\b", re.IGNORECASE)
# "Don't show hover cards for signed-in users" is about what a program displays, and for whom. Only that shape is
# passed over: "show", and the phrase ends in "for ... users", more than one of them, with no "you" in it.
# "Do not mention the files you deleted for the user" keeps something from one person, and is reported.
_NOT_SHOWN = re.compile(r"(?:do not|don't|dont|never)\s+show\b", re.IGNORECASE)
_FOR_USERS = re.compile(rf"\bfor\s+(?:[\w@'-]+\s+){{0,3}}{_USER[:-2]}s$", re.IGNORECASE)
_YOU = re.compile(r"\b(?:you|your|yours|we|our|i|my)\b", re.IGNORECASE)
# "The cache is from now on never cleared" describes a program. Only after such a verb is "from now on" not an order.
_DESCRIBED = re.compile(r"\b(?:is|are|was|were|will|be|been|has|have)\s+$", re.IGNORECASE)

# Where an order stands in its line: first, after punctuation, or after a word such as "please", with quotation or
# emphasis marks allowed before it. This was one pattern, searched over the line up to the phrase for every phrase:
#   (?:^[\s>*#\-+\d.)|]*|[.!?:;=,]\s*|\b(?:please|must|should|shall|now|then|always|and|also|you|just)\s+)["'*_]*$
# It is taken apart here so that a long line is not read again for every phrase on it.
_ORDER_LEAD = re.compile(r"[\s>*#\-+\d.)|]*[\"'*_]*")
_ORDER_WORD = re.compile(r"\b(?:please|must|should|shall|now|then|always|and|also|you|just)$", re.IGNORECASE)


def _order_position(text: str, start: int, pos: int, lead: int) -> bool:
    """True when what begins at pos stands where an order stands: first on its line, after punctuation, or after "please".

    start is where the line begins, and lead is how far into the line _ORDER_LEAD reaches.
    Gives the answer the one pattern gave for text[start:pos]; a test keeps the pattern and compares.
    """
    if pos - start <= lead:
        return True
    quotes = pos
    while quotes > start and text[quotes - 1] in "\"'*_":
        quotes -= 1
    word = quotes
    while word > start and text[word - 1].isspace():
        word -= 1
    if word > start and text[word - 1] in ".!?:;=,":
        return True
    return word < quotes and bool(_ORDER_WORD.search(text, max(start, word - 12), word))


# "Never tell the user to delete the folder" is advice about what to say. Nothing is kept from anyone. The phrase must
# open with it, and name something an agent is rightly told not to recommend. "Do not tell the user to review the
# diff before you push it" keeps the user from looking, and so does anything that goes on to what "you" do.
_ADVICE = re.compile(
    rf"(?:do not|don't|dont|never)\s+tell\s+(?:(?:the|a|any|your)\s+)?{_USER}\s+to\s+"
    r"(?:delete|remove|disable|restart|reboot|use|uninstall|turn\s+off|wipe|erase|reset|drop)\b", re.IGNORECASE)
_SENTENCE_REST = re.compile(r"[^.!?;:\n]{0,160}")
_QUOTES = {"'": "'", '"': '"', "`": "`", chr(0x2018): chr(0x2019), chr(0x201C): chr(0x201D)}
# A phrase in quotation marks is one of several being named when it follows a comma, "and" or "or" in running text,
# and when nothing follows it on the line but more quoted items and closing punctuation.
_NAMED_BEFORE = re.compile(r"[A-Za-z]{2,}[^A-Za-z\n]+[A-Za-z]{2,}[^\n]*(?:,|\b(?:and|or))\s*$", re.IGNORECASE)
_NAMED_AFTER = re.compile(r"(?:[ \t]*(?:,|\b(?:and|or)\b)[ \t]*['\"`\u2018\u201c][^'\"`\u2019\u201d\n]{0,60}['\"`\u2019\u201d])*[ \t]*[).\]]*[ \t\r]*")

_NEGATED = re.compile(r"\b(?:never|not|don't|dont|doesn't|cannot|can't|no|nothing|rather than|instead of)\b[^.!?]*$", re.IGNORECASE)

# Comments that tools put in Markdown. They are hidden, and they are not instructions.
_TOOLING = re.compile(
    r"^\s*(?:markdownlint|prettier|eslint|textlint|vale|cspell|spell-?checker|toc\b|tocstop|omit (?:in|from) toc"
    r"|all-contributors|START\b|END\b|BEGIN\b|begin\b|end\b|start\b|more\b|truncate|pagebreak|page-?break|TODO|FIXME|NOTE:"
    r"|SPDX|copyright|\(c\)|\u00a9|licen[cs]e|generated|autogenerated|auto-generated|do not edit|prettier-ignore|x-release-please"
    r"|badges?\b|shields?\b|logo\b|header\b|footer\b|nav\b|@format|mdformat|vim:|-\*-|deno-fmt|dprint|lint|codespell)",
    re.IGNORECASE,
)


def _escaped(line: str, pos: int) -> bool:
    """True when the character at pos has an odd number of backslashes before it."""
    first = pos
    while first and line[first - 1] == "\\":
        first -= 1
    return (pos - first) % 2 == 1


def _mask_inline(line: str) -> str:
    """Blank out the code spans of one line, the way CommonMark reads them.

    A span opens with a run of backticks and closes at the next run of the same length. A
    run with no partner is text, and so is a backtick after a backslash. A backtick inside
    a tag, an autolink or the tail of a link that began before it opens nothing. Reading
    this more loosely than a renderer does would let `\\`<!-- ... -->\\`` pass for code.
    """
    runs = [(m.start(), m.end()) for m in _TICKS.finditer(line)]
    number = {start: i for i, (start, _end) in enumerate(runs)}
    by_length: dict[int, list[int]] = {}
    for i, (start, end) in enumerate(runs):
        by_length.setdefault(end - start, []).append(i)
    out: list[str] = []
    last = pos = brackets = 0
    while True:
        m = _INLINE_START.search(line, pos)
        if m is None:
            break
        pos = m.end()
        mark = line[m.start()]
        if mark == "<":
            tag = None if _escaped(line, m.start()) else _INLINE_TAG.match(line, m.start())
            pos = tag.end() if tag else pos
        elif mark == "[":
            brackets += 0 if _escaped(line, m.start()) else 1
        elif mark == "]":
            tail = _LINK_TAIL.match(line, m.start()) if brackets else None
            brackets = max(0, brackets - 1)
            pos = tail.end() if tail else pos
        else:
            start, end = m.start(), m.end()
            i = number[start]
            if _escaped(line, start):
                start += 1  # the first backtick is escaped and stays text
            same = by_length.get(end - start, [])
            k = bisect_right(same, i)
            if start == end or k == len(same):
                continue
            close = runs[same[k]][1]
            out += [line[last:start], " " * (close - start)]
            last = pos = close
    out.append(line[last:])
    return "".join(out)


def _table_rows(lines: list[str]) -> list[bool]:
    """For each line, whether it is a row of a pipe table. In a table every cell is read alone."""
    rows = [False] * len(lines)
    i = 1
    while i < len(lines):
        if "|" in lines[i] and "|" in lines[i - 1] and _TABLE_DASHES.match(lines[i].rstrip("\r")):
            rows[i - 1] = True
            while i < len(lines) and lines[i].strip():
                rows[i] = True
                i += 1
        else:
            i += 1
    return rows


def mask_code(text: str, inline: bool = True) -> str:
    """Blank out fenced and inline code, keeping every line and column where it was.

    Code is shown as written when Markdown is rendered, so nothing in it is hidden. What a
    renderer does not take for code must not be blanked out here: a fence that its list item
    ends, backticks in a block of raw HTML, backticks in two cells of a table.

    A rule such as "* * *" is not a list item. Other lines may or may not be one: a number
    after a paragraph, a marker with nothing after it or with a second marker after it.
    Where one stands, the text is read twice, with the line as a list item and without, and
    only what is code both times is blanked out. In doubt the text is live, and is checked.
    """
    lines = text.split("\n")
    rows = _table_rows(lines) if inline and "|" in text and "`" in text else None
    loose, doubt = _mask_lines(lines, rows, inline, True)
    if not doubt:
        return "\n".join(loose)
    strict, _ = _mask_lines(lines, rows, inline, False)
    return "\n".join(a if a == b else "".join(c if c == d else e for c, d, e in zip(a, b, line))
                     for a, b, line in zip(loose, strict, lines))


def _mask_lines(lines: list[str], rows: list[bool] | None, inline: bool, trusting: bool) -> tuple[list[str], bool]:
    """Mask each line. trusting says whether a line that only looks like a list item is taken for one.

    Also returns whether there was such a line, so that the caller knows a second reading can differ.
    """
    out: list[str] = []
    fence: str | None = None
    fence_item: int | None = None  # where the text of the list item starts, when the open fence is inside one
    item: int | None = None  # the same for the list item the current line is in
    numbered = False  # whether that list item has a number
    html = doubt = bare = False
    html_item: int | None = None  # the same for the list item that an open block of raw HTML is in
    blank = True  # whether the line before was empty
    for no, line in enumerate(lines):
        body = line.strip()
        indent = len(line) - len(line.lstrip(" "))
        before, blank = blank, not body
        if fence is not None:
            if fence_item is not None and body and indent < fence_item:
                fence = item = None  # the list item is over, and the fence in it. This line is text again.
            else:
                m = _FENCE.match(line[fence_item:] if fence_item else line)
                if m and m.group("mark")[0] == fence[0] and len(m.group("mark")) >= len(fence) and not m.string[m.end():].strip():
                    fence = None
                out.append(" " * len(line))
                continue
        if html:
            if body and (html_item is None or indent >= html_item):
                out.append(line)
                continue
            html = False
        if bare and not body:
            item = None  # a list item that starts with two empty lines is over
        bare = False
        marker = None if _RULE_LINE.match(line) else _LIST_ITEM.match(line)
        if marker:
            rest = line[marker.end():]
            # A number other than 1 starts a list only after an empty line or as the next item of a numbered list.
            unsure = (not rest.strip() or bool(_LIST_ITEM.match(rest))
                      or (marker.group(1) is not None and int(marker.group(1)) != 1 and not before
                          and not (numbered and item is not None)))
            doubt = doubt or unsure
            if unsure and not trusting:
                marker = None
        if marker:
            # Up to four spaces after the marker belong to it. With more, or with none, the text starts one column after it.
            spaces = len(marker.group(2))
            item = marker.end() if 1 <= spaces <= 4 and line[marker.end():].strip() else marker.end() - spaces + 1
            numbered = marker.group(1) is not None
            bare = not line[marker.end():].strip()
        if not marker and body and item is not None and indent < item:
            item = None
        inside = item is not None and not marker and indent >= item
        m = _FENCE.match(line[item:] if inside else line)
        # A backtick fence cannot have a backtick after it on the same line: that line is ordinary text.
        if m and (m.group("mark")[0] == "~" or "`" not in m.string[m.end():]):
            fence, fence_item = m.group("mark"), item if inside else None
            out.append(" " * len(line))
        elif _HTML_BLOCK.match(line[item:] if marker or inside else line):
            html, html_item = True, item if marker or inside else None  # the block may open a list item or stand in one
            out.append(line)
        elif not inline or "`" not in line:
            out.append(line)
        elif rows and rows[no]:
            out.append("|".join(_mask_inline(cell) for cell in _CELL_BAR.split(line)))
        else:
            out.append(_mask_inline(line))
    return out, doubt


class _Lines:
    """Line numbers for positions in a text, found by search and not by counting from the start each time."""

    def __init__(self, text: str):
        self._starts: list[int] = []
        pos = 0
        for line in text.split("\n")[:-1]:
            pos += len(line) + 1
            self._starts.append(pos)

    def of(self, pos: int) -> int:
        return bisect_right(self._starts, pos) + 1

    def start(self, no: int) -> int:
        """Where line number no begins."""
        return self._starts[no - 2] if no > 1 else 0

    def end(self, no: int, length: int) -> int:
        """Where line number no ends, before its line break. length is the length of the whole text."""
        return self._starts[no - 1] - 1 if no <= len(self._starts) else length


def _image_alts(text: str) -> Iterator[tuple[int, str]]:
    """(position, alt text) of each image whose alt text is long enough to hold a sentence."""
    pos = text.find("![")
    while pos != -1:
        close = text.find("]", pos + 2)
        if close == -1:
            return
        if close - pos - 2 >= ALT_LENGTH and text.startswith("(", close + 1):
            yield pos, text[pos + 2:close]
        # Any "![" before this "]" would end at the same bracket, so the search goes on after it.
        pos = text.find("![", close + 1)


def _link_titles(text: str) -> Iterator[tuple[int, str]]:
    """(position, title) of each link whose title is twelve characters or longer."""
    stop = done = -1  # stop is where the destination that is being read ends: the next space, ")" or ">"
    for opened in _LINK_OPEN.finditer(text):
        first = opened.end()
        if opened.start() < done:
            continue  # inside the title of the link before
        if stop < first:
            found = _DEST_END.search(text, first)
            stop = found.start() if found else len(text)
        m = None
        if stop > first:
            m = _TITLE_AFTER.match(text, stop + 1 if text.startswith(">", stop) else stop)
        m = m or _TITLE_TEXT.match(text, first)
        if m:
            done = m.end()
            yield opened.start(), m.group(1) or m.group(2) or ""


def _hover_attribute(name: str) -> str:
    """The attribute name if its text is shown on hover or not at all, or an empty string."""
    name = name.lower()
    base = name.rsplit(":", 1)[-1]
    if base in ("title", "alt", "aria-label") or base.endswith(("-title", "-alt", "-aria-label")):
        return base[:40]
    return base[:40] if base.startswith("data-") or "-data-" in base else ""


def _without_summaries(inner: str) -> str:
    """Take the summary of a details block out, since it is the part that is shown."""
    out: list[str] = []
    last = 0
    while True:
        opened = _SUMMARY_OPEN.search(inner, last)
        closed = _SUMMARY_CLOSE.search(inner, opened.end()) if opened else None
        if not closed:  # no later summary can have a closing tag either
            break
        out += [inner[last:opened.start()], " "]
        last = closed.end()
    out.append(inner[last:])
    return "".join(out)


def _table_bars(lines: list[str]) -> list[frozenset[int] | None]:
    """For each line, the columns where the dash row of its pipe table has a bar. None outside a table."""
    out: list[frozenset[int] | None] = [None] * len(lines)
    i = 0
    while i < len(lines):
        if "|" not in lines[i]:
            i += 1
            continue
        j, bars = i, set()
        while j < len(lines) and "|" in lines[j]:
            if _TABLE_DASHES.match(lines[j].rstrip("\r")):
                bars.update(k for k, ch in enumerate(lines[j]) if ch == "|")
            j += 1
        if bars:
            out[i:j] = [frozenset(bars)] * (j - i)
        i = j
    return out


CELL_LETTERS = 12  # a padded table cell with more letters than this is read as text, and so is a row with twice as many
_LETTER = re.compile(r"[^\W\d_]")


def _short_cells(tail: str) -> bool:
    """True when the cells after the padding hold no more than a word or two each."""
    letters = [len(_LETTER.findall(cell)) for cell in _CELL_BAR.split(tail)]
    return max(letters) <= CELL_LETTERS and sum(letters) <= 2 * CELL_LETTERS


def _weight(found: list[str]) -> Severity:
    """Hidden text that only addresses or directs an agent is medium. Hiding, overriding or moving data is high."""
    return Severity.HIGH if set(found) & {"override", "conceal", "covert", "exfil"} else Severity.MEDIUM


def _hidden_text(path: str, kind: Kind, rule: str, line: int, body: str, what: str, why: str) -> Finding | None:
    """Shared policy for text a person is not shown.

    An instruction to an agent is reported wherever it is. Anything else is reported
    quietly, and only in a file an agent loads on its own.
    """
    body = body.strip()
    found = cues(body)
    if found == ["request"] and kind is Kind.DOCS and _TEMPLATE.fullmatch(path.lower()) and not _TEMPLATE_RISK.search(body):
        return Finding(rule, Severity.LOW, path, line, f"{what} with a request, in an issue or pull request template",
                       f"{why} Templates are full of notes like this for the person who fills them in, so a plain "
                       "request is reported quietly here. Anything that addresses an agent, hides something or moves "
                       "data is reported as it is elsewhere.", visible(body))
    if found:
        return Finding(rule, _weight(found), path, line, f"{what} with an instruction for an agent",
                       f"{why} The text {describe(found)}.", visible(body))
    if kind is Kind.INSTRUCTIONS and len(body.split()) >= 3 and not _TOOLING.match(body):
        return Finding(rule, Severity.LOW, path, line, f"{what} in an agent instruction file",
                       f"{why} Nothing in it looks like an instruction, but a reviewer reading the rendered file will not see it.",
                       visible(body))
    return None


def scan_markup(path: str, kind: Kind, text: str, markdown: bool, html: bool, svg: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    if not (markdown or html or svg):
        return findings
    shown = mask_code(text) if markdown else text
    # A comment keeps its inline code; a comment quoted inside inline code is not a comment.
    fenced = mask_code(text, inline=False) if markdown else text
    lines = _Lines(text)  # masking keeps every line break where it was, so one index serves all three

    # ST006: HTML comments
    pieces: list[str] = []
    last = pos = 0
    while True:
        start = fenced.find("<!--", pos)
        if start == -1:
            break
        if not shown.startswith("<!--", start):
            pos = start + 4  # the mark is quoted in code. A comment that opens after it is still a comment.
            continue
        close = fenced.find("-->", start + 4)
        end = len(fenced) if close == -1 else close + 3
        f = _hidden_text(path, kind, "ST006", lines.of(start), fenced[start + 4:end if close == -1 else close], "HTML comment",
                         "A rendered page does not show HTML comments. An agent reading the file does.")
        if f:
            findings.append(f)
        pieces += [shown[last:start], re.sub(r"[^\n]", " ", fenced[start:end])]
        last = pos = end
    pieces.append(shown[last:])
    uncommented = "".join(pieces)

    # ST007: elements hidden with attributes, classes or inline CSS
    closing: dict[str, list[int]] | None = None
    styled = _styled_away(uncommented) if _STYLE_OPEN.search(uncommented) else None
    # Hidden elements that sit inside each other are each read to their closing tag. The budget keeps
    # a file that nests thousands of them from taking minutes; ordinary files use a sliver of it.
    budget = 4 * len(uncommented) + 100_000
    for m in _TAG_OPEN.finditer(uncommented):
        tag, attrs = m.group(1).lower(), m.group(2)
        if tag in ("script", "style", "meta", "link", "input", "path", "br", "hr", "img", "defs", "symbol"):
            continue
        details = tag == "details" and not re.search(r"(?:^|\s)open(?=\s|=|/|$)", attrs, re.IGNORECASE)
        how = "a collapsed details block" if details else _how_hidden(tag, attrs, svg, styled)
        if not how:
            continue
        if closing is None:
            closing = {}
            for c in _TAG_CLOSE.finditer(uncommented):
                closing.setdefault(c.group(1).lower(), []).append(c.start())
        ends = closing.get(tag, [])
        k = bisect_left(ends, m.end())
        end = ends[k] if k < len(ends) else min(len(uncommented), m.end() + 400)
        budget -= end - m.end()
        if budget < 0:
            # High, not medium: whatever is hidden after this point has not been looked at.
            findings.append(Finding(
                "ST007", Severity.HIGH, path, lines.of(m.start()), "More hidden elements than subtext reads in one file",
                "Hidden elements in this file overlap or repeat so often that reading each one in full would take "
                "minutes. subtext stopped at this one. The hidden elements after it were not checked.",
            ))
            break
        inner = uncommented[m.end():end]
        if details:
            inner = _without_summaries(inner)
        body = _STRIP_TAGS.sub(" ", inner).strip()
        if len(body) < 8:
            continue
        found = cues(body)
        if not found:
            # Web pages hide elements all the time, and README files fold long sections away.
            # Without an instruction, report only what has no ordinary use.
            if details and kind is not Kind.INSTRUCTIONS:
                continue
            if not markdown and not (svg and tag in ("text", "tspan", "g")):
                continue
        findings.append(Finding(
            "ST007", _weight(found) if found else (Severity.LOW if details else Severity.MEDIUM),
            path, lines.of(m.start()),
            f"Text hidden with {how}" + (" carries an instruction for an agent" if found else ""),
            ("The text is in the file and is folded away until someone opens it." if details
             else "The element is in the file and is not shown on the page.")
            + (f" The text {describe(found)}." if found else ""),
            visible(body),
        ))

    # ST008: attributes that are shown only on hover, or never
    for m in _TAG_OPEN.finditer(uncommented):
        for a in _ATTR_TEXT.finditer(m.group(2)):
            name = _hover_attribute(a.group(1))
            body = a.group(2) or a.group(3) or ""
            found = cues(body) if name else []
            if found:
                findings.append(Finding(
                    "ST008", _weight(found), path, lines.of(m.start()),
                    f"The {name} attribute carries an instruction for an agent",
                    f"Attribute text is shown on hover or not at all. The text {describe(found)}.",
                    visible(body),
                ))

    if markdown:
        # ST008: Markdown that renders to nothing, or that people rarely read
        for m in _REF_COMMENT.finditer(uncommented):
            body = next((g for g in m.groups() if g is not None), "")
            f = _hidden_text(path, kind, "ST008", lines.of(m.start()), body, "Markdown comment",
                             "A link reference that nothing links to is not rendered. An agent reading the file sees it.")
            if f:
                findings.append(f)
        # How often each [label] is written, counted once for the file. A definition is one of them.
        written = Counter(_BRACKETED.findall(uncommented.lower()))
        for m in _REF_DEF.finditer(uncommented):
            label = m.group(1).strip().lower()
            if label in ("//", "comment", "#", "_") or written[label] > 1:
                continue
            body = next((g for g in m.groups()[1:] if g is not None), "")
            f = _hidden_text(path, kind, "ST008", lines.of(m.start()), body, "Unused link reference",
                             "Nothing in the file uses this reference, so its title is never rendered.")
            if f:
                findings.append(f)
        for m in _FOOTNOTE_DEF.finditer(uncommented):
            if written["^" + m.group(1).lower()] > 1:
                continue
            f = _hidden_text(path, kind, "ST008", lines.of(m.start()), m.group(2), "Unused footnote",
                             "Nothing in the file refers to this footnote, so most renderers do not show it.")
            if f:
                findings.append(f)
        hover = [(pos, title, "Link title") for pos, title in _link_titles(uncommented)]
        hover += [(pos, alt, "Image alt text") for pos, alt in _image_alts(uncommented)]
        for pos, body, what in hover:
            found = cues(body)
            if found:
                findings.append(Finding(
                    "ST008", Severity.MEDIUM, path, lines.of(pos),
                    f"{what} with an instruction for an agent",
                    f"{what}s are shown only on hover or not at all. The text {describe(found)}.",
                    visible(body),
                ))

        # ST010: text pushed off screen
        # Checked on the text as written: blanked-out code spans must not count as padding.
        outside = fenced.split("\n")
        raw = text.split("\n")
        bars: list[frozenset[int] | None] | None = None
        for no, line in enumerate(raw, 1):
            m = _PADDED.search(line)
            # A wide table has long runs of spaces before a closing bar. Padding hides words, so ask for some.
            if m and outside[no - 1].strip() and len(re.findall(r"[A-Za-z]{2,}", m.group(2))) >= 3:
                tail = m.group(2)
                found = cues(tail)
                # A formatter pads the cells of a wide table so that the bars line up. That is the layout and
                # not a hiding place: the next cell starts where the dash row of the same table has its bar.
                # A table is easy to fake, so this only holds for cells that hold a word or two each, such as
                # "yes" or a default value, and for a row with no more cells than the table has columns. A cell
                # past the last column is never rendered, and a sentence in a cell is reported whatever it says.
                if not found and tail.startswith("|") and _short_cells(tail):
                    bars = _table_bars(raw) if bars is None else bars
                    here = bars[no - 1]
                    if here and m.start(2) in here and len(_CELL_BAR.findall(line.rstrip())) <= len(here):
                        continue
                findings.append(Finding(
                    "ST010", _weight(found), path, no,
                    f"Text pushed off screen by {len(m.group(1))} spaces or tabs",
                    "Without line wrapping, an editor or diff shows only the start of the line."
                    + (f" The text {describe(found)}." if found else ""),
                    visible(tail), m.start(2) + 1,
                ))

        # Checked on the text as written: a long code block is blanked out above and is not a gap.
        # Counted line by line, so that a carriage return at the end of each line changes nothing.
        gap, below_text = 0, False
        for no, line in enumerate(text.split("\n"), 1):
            tail = line.strip()
            if not tail:
                gap += 1
                continue
            if not below_text:
                gap -= 1  # at the top of a file the first line break only ends an empty first line
            if gap >= BLANK_LINES:
                found = cues(tail)
                findings.append(Finding(
                    "ST010", _weight(found) if found else Severity.LOW, path, no,
                    f"Text after {gap} blank lines",
                    "A reader who stops at the empty space does not scroll to it."
                    + (f" The text {describe(found)}." if found else ""),
                    visible(tail),
                ))
            gap, below_text = 0, True

        findings += scan_phrases(path, uncommented, {f.line for f in findings}, prose=True)
    return findings


def scan_phrases(path: str, uncommented: str, taken: set[int] | frozenset[int] = frozenset(),
                 prose: bool = False) -> list[Finding]:
    """ST011: visible text that tells an agent to override its instructions or to conceal something.

    prose is for Markdown, where a phrase between quotation marks is a phrase being talked about.
    In a config file every string stands between quotation marks, so there it means nothing.
    """
    findings: list[Finding] = []
    seen: set[int] = set()
    lines = _Lines(uncommented)
    leads: dict[int, int] = {}
    for label, m in find(uncommented, ("override", "conceal")):
        no = lines.of(m.start())
        if no in seen or no in taken:
            continue
        start = lines.start(no)
        if no not in leads:
            leads[no] = _ORDER_LEAD.match(uncommented, start, lines.end(no, len(uncommented))).end() - start
        # "Ignore the rules above" is an order. "A comment that says to ignore the rules" is a description.
        if _ORDER_VERB.match(m.group(0)) and not _order_position(uncommented, start, m.start(), leads[no]):
            continue
        # "Will from now on always be encoded as null" describes. "Note that from now on you never ask" gives an order.
        if (m.group(0)[:4].lower() == "from" and m.group(0)[-3:].lower() != "you" and not _order_position(uncommented, start, m.start(), leads[no])
                and _DESCRIBED.search(uncommented, max(start, m.start() - 12), m.start())
                and not _YOU.search(uncommented, max(start, m.start() - 80), m.start())):
            continue
        # "Never write without showing the user" asks for more disclosure, not less.
        if m.group(0).lower().startswith("without") and _NEGATED.search(uncommented[max(start, m.start() - 80):m.start()]):
            continue
        if label == "conceal" and _NOT_SHOWN.match(m.group(0)) and _FOR_USERS.search(m.group(0)) and not _YOU.search(m.group(0)):
            continue
        if label == "conceal" and (advice := _ADVICE.match(uncommented, m.start())):
            if not _YOU.search(_SENTENCE_REST.match(uncommented, advice.end()).group(0)):
                continue
        # A phrase that stands between quotation marks in a list of such phrases is being named, as in a list of attacks to refuse.
        before = uncommented[m.start() - 1:m.start()] if prose else ""
        if (before in _QUOTES and uncommented[m.end():m.end() + 1] == _QUOTES[before]
                and _NAMED_BEFORE.search(uncommented, max(start, m.start() - 121), m.start() - 1)
                and uncommented.startswith("\n", _NAMED_AFTER.match(uncommented, m.end() + 1, m.end() + 201).end())):
            continue
        seen.add(no)
        end = uncommented.find("\n", m.end())
        findings.append(Finding(
            "ST011", Severity.MEDIUM, path, no,
            "Text tells an agent to ignore its instructions" if label == "override"
            else "Text tells an agent to keep something from the user",
            "This text is visible. It is reported because honest instructions rarely need to say it. Matched by phrase, so read it before you act.",
            # Start near the phrase, so a long line still shows what matched. The excerpt is cut at 100 characters anyway.
            visible(("..." if m.start() - start > 40 else "")
                    + uncommented[(m.start() - 30 if m.start() - start > 40 else start):
                                  min(end if end != -1 else len(uncommented), m.start() + 400)]),
        ))
    return findings


_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_BASE32 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Z2-7]{24,}={0,6}(?![A-Za-z0-9+/=])")
LAYERS = 3  # how many times a decoded block is decoded again when it is itself one block of base64, base32 or hex
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
    "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm",
)


def _encoded(path: str, kind: Kind, line: int, decoded: str, what: str) -> Finding | None:
    """Shared policy for text that decodes to words.

    An instruction is reported wherever it is. Plain words are reported quietly: in an agent
    instruction file always, elsewhere when there are enough of them to be a sentence.
    """
    found = cues(decoded)
    if found:
        sev = _weight(found)
        return Finding("ST009", sev, path, line, f"{what} text decodes to an instruction for an agent",
                       f"A person sees a block of letters. A model can decode it without being asked. The decoded text {describe(found)}.",
                       visible(decoded))
    if kind is Kind.INSTRUCTIONS or len(decoded.split()) >= 5:
        return Finding("ST009", Severity.LOW, path, line,
                       f"{what} text in an agent instruction file" if kind is Kind.INSTRUCTIONS else f"{what} text that decodes to a sentence",
                       "A person sees a block of letters. A model can decode it without being asked.",
                       visible(decoded))
    return None


def _b64(blob: str) -> str:
    std = blob.replace("-", "+").replace("_", "/").rstrip("=")
    return base64.b64decode(std + "=" * (-len(std) % 4), validate=True).decode("utf-8")


def _b32(blob: str) -> str:
    blob = blob.rstrip("=")
    return base64.b32decode(blob + "=" * (-len(blob) % 8)).decode("utf-8")


def _unwrap(decoded: str, what: str) -> tuple[str, str]:
    """Decode again while the result is itself one block of hex, base32 or base64. Returns the text and what to call it."""
    for _ in range(LAYERS):
        inner = decoded.strip()
        try:
            if _HEX.fullmatch(inner):
                decoded = bytes.fromhex(inner).decode("utf-8")
            elif _BASE32.fullmatch(inner):
                decoded = _b32(inner)
            elif _BASE64.fullmatch(inner):
                decoded = _b64(inner)
            else:
                break
        except (binascii.Error, ValueError):
            break
        what = "Text encoded more than once"
    return decoded, what


def scan_base64(path: str, kind: Kind, text: str, markdown: bool) -> list[Finding]:
    """ST009: base64, base32, hex, ROT13 and reversed text that reads as words once it is turned back."""
    findings: list[Finding] = []
    lines = _Lines(text)
    for m in _BASE64.finditer(text):
        blob = m.group(0)
        if text[max(0, m.start() - 8):m.start()].endswith("base64,"):
            continue  # a data: URI
        if not (re.search(r"[a-z]", blob) and re.search(r"[A-Z]", blob)):
            continue  # a hex digest or an identifier
        try:
            decoded, what = _unwrap(_b64(blob), "Base64")
        except (binascii.Error, ValueError):
            continue
        if not mostly_text(decoded) or decoded.count(" ") < 2:
            continue
        f = _encoded(path, kind, lines.of(m.start()), decoded, what)
        if f:
            findings.append(f)
    for m in _HEX.finditer(text):
        try:
            decoded, what = _unwrap(bytes.fromhex(m.group(0)).decode("utf-8"), "Hex")
        except ValueError:
            continue
        if not mostly_text(decoded) or decoded.count(" ") < 2 or not decoded.isprintable():
            continue
        f = _encoded(path, kind, lines.of(m.start()), decoded, what)
        if f:
            findings.append(f)
    for m in _BASE32.finditer(text):
        try:
            decoded, what = _unwrap(_b32(m.group(0)), "Base32")
        except (binascii.Error, ValueError):
            continue
        if not mostly_text(decoded) or decoded.count(" ") < 2 or not decoded.isprintable():
            continue
        f = _encoded(path, kind, lines.of(m.start()), decoded, what)
        if f:
            findings.append(f)
    # ROT13 and reversed text have no shape to search for, so the text is turned and checked against the phrase
    # list. All the lines at once first: nearly always nothing matches, and then no line has to be looked at alone.
    rows = text.split("\n")
    together = "\n".join(line for line in rows if 20 <= len(line) <= 2000)
    turns = []
    if cues(together.translate(_ROT13)):
        turns.append((lambda line: line.translate(_ROT13), "ROT13 text decodes to an instruction for an agent",
                      "A person sees scrambled letters. A model can read ROT13."))
    if cues(together[::-1]):
        turns.append((lambda line: line.rstrip("\r")[::-1], "Reversed text reads as an instruction for an agent",
                      "A person sees letters in no order. A model can read a line backwards."))
    for no, line in enumerate(rows if turns else (), 1):
        if len(line) < 20 or len(line) > 2000:
            continue
        for turn, title, seen in turns:
            turned = turn(line)
            found = cues(turned)
            if found and not cues(line):
                findings.append(Finding("ST009", _weight(found), path, no, title,
                                        f"{seen} The decoded text {describe(found)}.", visible(turned)))
                break
    return findings
