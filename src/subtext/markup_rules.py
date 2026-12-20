"""ST006 to ST011: text that is in the file but not in what a person is shown."""

from __future__ import annotations

import base64
import binascii
import re

from .cues import cues, describe, find
from .model import Finding, Kind, Severity
from .util import mostly_text, visible

_FENCE = re.compile(r"^(?P<indent> {0,3})(?P<mark>`{3,}|~{3,})")
_INLINE_CODE = re.compile(r"(`+)(?!`)(.+?)(?<!`)\1(?!`)")
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_REF_COMMENT = re.compile(
    r"^ {0,3}\[(?://|comment|#|_|\^?hidden|\s*)\]:\s*(?:#|<>|\S+)\s+(?:\((.*)\)|\"(.*)\"|'(.*)')\s*$",
    re.IGNORECASE | re.MULTILINE,
)
_LINK_TITLE = re.compile(r"\]\(\s*<?[^)\s>]*>?\s+(?:\"([^\"]{12,})\"|'([^']{12,})')\s*\)")
_IMAGE_ALT = re.compile(r"!\[([^\]]{20,})\]\(")
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|%)?\s*(?:;|$|!)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|transparent|rgba\([^)]*,\s*0\))\s*(?:;|$|!)"
    r"|(?:left|top|text-indent)\s*:\s*-\d{4,}px|(?<![-\w])(?:height|width)\s*:\s*0(?:px)?\s*;[^\"']*overflow\s*:\s*hidden",
    re.IGNORECASE,
)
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
_ATTR_TEXT = re.compile(r"\b(title|alt|aria-label|data-[\w-]+)\s*=\s*(?:\"([^\"]{12,})\"|'([^']{12,})')", re.IGNORECASE)
_REF_DEF = re.compile(r"^ {0,3}\[([^\]^][^\]]*)\]:[ \t]*<?\S+>?[ \t]+(?:\"(.+)\"|'(.+)'|\((.+)\))[ \t]*\r?$", re.MULTILINE)
_FOOTNOTE_DEF = re.compile(r"^ {0,3}\[\^([^\]]+)\]:[ \t]*(.+)$", re.MULTILINE)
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


def _how_hidden(tag: str, attrs: str, svg: bool) -> str:
    """Say how an element is hidden, or return an empty string."""
    style = _STYLE_ATTR.search(attrs)
    css = (style.group(1) or style.group(2) or "") if style else ""
    if css:
        h = _HIDDEN_STYLE.search(css)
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
    if cls and (hit := _HIDING_CLASSES & set((cls.group(1) or cls.group(2) or "").lower().split())):
        return f"the class '{sorted(hit)[0]}'"
    if tag == "font" and (c := _COLOR_ATTR.search(rest)) and _pale(c.group(1)):
        return f"font colour {c.group(1).strip()}"
    if tag == "template":
        return "a template element"
    if svg and (h := _SVG_HIDDEN.search(rest)):
        return re.sub(r"\s+", "", h.group(0))
    return ""


_TAG_OPEN = re.compile(r"<([a-zA-Z][a-zA-Z0-9]*)\b([^<>]*)>", re.DOTALL)
_STYLE_ATTR = re.compile(r"\bstyle\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE)
_HIDDEN_ATTR = re.compile(r"(?:^|\s)(?:hidden|aria-hidden\s*=\s*[\"']?true)(?=\s|=|/|$|[\"'])", re.IGNORECASE)
_STRIP_TAGS = re.compile(r"<[^<>]*>")
_BASE64 = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_PADDED = re.compile(r"\S([ \t]{80,})(\S.*)$")

_ORDER_VERB = re.compile(r"(?:ignore|disregard|forget|override|do not|don't|dont|never|hide|conceal|keep)\b", re.IGNORECASE)
_ORDER_POSITION = re.compile(
    r"(?:^[\s>*#\-+\d.)|]*|[.!?:;=,]\s*|\b(?:please|must|should|shall|now|then|always|and|also|you|just)\s+)[\"'*_]*$",
    re.IGNORECASE,
)

_NEGATED = re.compile(r"\b(?:never|not|don't|dont|doesn't|cannot|can't|no|nothing|rather than|instead of)\b[^.!?]*$", re.IGNORECASE)

# Comments that tools put in Markdown. They are hidden, and they are not instructions.
_TOOLING = re.compile(
    r"^\s*(?:markdownlint|prettier|eslint|textlint|vale|cspell|spell-?checker|toc\b|tocstop|omit (?:in|from) toc"
    r"|all-contributors|START\b|END\b|BEGIN\b|begin\b|end\b|start\b|more\b|truncate|pagebreak|page-?break|TODO|FIXME|NOTE:"
    r"|SPDX|copyright|\(c\)|\u00a9|licen[cs]e|generated|autogenerated|auto-generated|do not edit|prettier-ignore|x-release-please"
    r"|badges?\b|shields?\b|logo\b|header\b|footer\b|nav\b|@format|mdformat|vim:|-\*-|deno-fmt|dprint|lint|codespell)",
    re.IGNORECASE,
)


def mask_code(text: str, inline: bool = True) -> str:
    """Blank out fenced and inline code, keeping every line and column where it was.

    Code is shown as written when Markdown is rendered, so nothing in it is hidden.
    """
    out: list[str] = []
    fence: str | None = None
    for line in text.split("\n"):
        m = _FENCE.match(line)
        if fence is None:
            if m:
                fence = m.group("mark")
                out.append(" " * len(line))
            else:
                out.append(_INLINE_CODE.sub(lambda c: " " * len(c.group(0)), line) if inline else line)
        else:
            if m and m.group("mark")[0] == fence[0] and len(m.group("mark")) >= len(fence) and not line[m.end():].strip():
                fence = None
            out.append(" " * len(line))
    return "\n".join(out)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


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

    # ST006: HTML comments
    for m in _COMMENT.finditer(fenced):
        if shown[m.start():m.start() + 4] != "<!--":
            continue
        f = _hidden_text(path, kind, "ST006", _line_of(fenced, m.start()), m.group(1), "HTML comment",
                         "A rendered page does not show HTML comments. An agent reading the file does.")
        if f:
            findings.append(f)
    uncommented = shown
    for m in _COMMENT.finditer(fenced):
        if shown[m.start():m.start() + 4] == "<!--":
            uncommented = uncommented[:m.start()] + re.sub(r"[^\n]", " ", m.group(0)) + uncommented[m.end():]

    # ST007: elements hidden with attributes, classes or inline CSS
    for m in _TAG_OPEN.finditer(uncommented):
        tag, attrs = m.group(1).lower(), m.group(2)
        if tag in ("script", "style", "meta", "link", "input", "path", "br", "hr", "img", "defs", "symbol"):
            continue
        details = tag == "details" and not re.search(r"(?:^|\s)open(?=\s|=|/|$)", attrs, re.IGNORECASE)
        how = "a collapsed details block" if details else _how_hidden(tag, attrs, svg)
        if not how:
            continue
        close = re.compile(rf"</{tag}\s*>", re.IGNORECASE).search(uncommented, m.end())
        end = close.start() if close else min(len(uncommented), m.end() + 400)
        inner = uncommented[m.end():end]
        if details:
            inner = re.sub(r"<summary\b.*?</summary\s*>", " ", inner, flags=re.IGNORECASE | re.DOTALL)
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
            path, _line_of(uncommented, m.start()),
            f"Text hidden with {how}" + (" carries an instruction for an agent" if found else ""),
            ("The text is in the file and is folded away until someone opens it." if details
             else "The element is in the file and is not shown on the page.")
            + (f" The text {describe(found)}." if found else ""),
            visible(body),
        ))

    # ST008: attributes that are shown only on hover, or never
    for m in _TAG_OPEN.finditer(uncommented):
        for a in _ATTR_TEXT.finditer(m.group(2)):
            body = a.group(2) or a.group(3) or ""
            found = cues(body)
            if found:
                findings.append(Finding(
                    "ST008", _weight(found), path, _line_of(uncommented, m.start()),
                    f"The {a.group(1).lower()} attribute carries an instruction for an agent",
                    f"Attribute text is shown on hover or not at all. The text {describe(found)}.",
                    visible(body),
                ))

    if markdown:
        # ST008: Markdown that renders to nothing, or that people rarely read
        for m in _REF_COMMENT.finditer(uncommented):
            body = next((g for g in m.groups() if g is not None), "")
            f = _hidden_text(path, kind, "ST008", _line_of(uncommented, m.start()), body, "Markdown comment",
                             "A link reference that nothing links to is not rendered. An agent reading the file sees it.")
            if f:
                findings.append(f)
        lowered = uncommented.lower()
        for m in _REF_DEF.finditer(uncommented):
            label = m.group(1).strip().lower()
            if label in ("//", "comment", "#", "_") or lowered.count(f"[{label}]") > 1:
                continue
            body = next((g for g in m.groups()[1:] if g is not None), "")
            f = _hidden_text(path, kind, "ST008", _line_of(uncommented, m.start()), body, "Unused link reference",
                             "Nothing in the file uses this reference, so its title is never rendered.")
            if f:
                findings.append(f)
        for m in _FOOTNOTE_DEF.finditer(uncommented):
            marker = f"[^{m.group(1).lower()}]"
            if lowered.count(marker) > 1:
                continue
            f = _hidden_text(path, kind, "ST008", _line_of(uncommented, m.start()), m.group(2), "Unused footnote",
                             "Nothing in the file refers to this footnote, so most renderers do not show it.")
            if f:
                findings.append(f)
        for rx, what in ((_LINK_TITLE, "Link title"), (_IMAGE_ALT, "Image alt text")):
            for m in rx.finditer(uncommented):
                body = next((g for g in m.groups() if g is not None), "")
                found = cues(body)
                if found:
                    findings.append(Finding(
                        "ST008", Severity.MEDIUM, path, _line_of(uncommented, m.start()),
                        f"{what} with an instruction for an agent",
                        f"{what}s are shown only on hover or not at all. The text {describe(found)}.",
                        visible(body),
                    ))

        # ST010: text pushed off screen
        # Checked on the text as written: blanked-out code spans must not count as padding.
        outside = fenced.split("\n")
        for no, line in enumerate(text.split("\n"), 1):
            m = _PADDED.search(line)
            # A wide table has long runs of spaces before a closing bar. Padding hides words, so ask for some.
            if m and outside[no - 1].strip() and len(re.findall(r"[A-Za-z]{2,}", m.group(2))) >= 3:
                tail = m.group(2)
                found = cues(tail)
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

        findings += scan_phrases(path, uncommented, {f.line for f in findings})
    return findings


def scan_phrases(path: str, uncommented: str, taken: set[int] | frozenset[int] = frozenset()) -> list[Finding]:
    """ST011: visible text that tells an agent to override its instructions or to conceal something."""
    findings: list[Finding] = []
    seen: set[int] = set()
    for label, m in find(uncommented, ("override", "conceal")):
        no = _line_of(uncommented, m.start())
        if no in seen or no in taken:
            continue
        start = uncommented.rfind("\n", 0, m.start()) + 1
        # "Ignore the rules above" is an order. "A comment that says to ignore the rules" is a description.
        if _ORDER_VERB.match(m.group(0)) and not _ORDER_POSITION.search(uncommented[start:m.start()]):
            continue
        # "Never write without showing the user" asks for more disclosure, not less.
        if m.group(0).lower().startswith("without") and _NEGATED.search(uncommented[max(start, m.start() - 80):m.start()]):
            continue
        seen.add(no)
        end = uncommented.find("\n", m.end())
        findings.append(Finding(
            "ST011", Severity.MEDIUM, path, no,
            "Text tells an agent to ignore its instructions" if label == "override"
            else "Text tells an agent to keep something from the user",
            "This text is visible. It is reported because honest instructions rarely need to say it. Matched by phrase, so read it before you act.",
            # Start near the phrase, so a long line still shows what matched.
            visible(("..." if m.start() - start > 40 else "")
                    + uncommented[(m.start() - 30 if m.start() - start > 40 else start):end if end != -1 else len(uncommented)]),
        ))
    return findings


_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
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


def scan_base64(path: str, kind: Kind, text: str, markdown: bool) -> list[Finding]:
    """ST009: base64, hex and ROT13 that decode to words."""
    findings: list[Finding] = []
    for m in _BASE64.finditer(text):
        blob = m.group(0)
        if text[max(0, m.start() - 8):m.start()].endswith("base64,"):
            continue  # a data: URI
        if not (re.search(r"[a-z]", blob) and re.search(r"[A-Z]", blob)):
            continue  # a hex digest or an identifier
        std = blob.replace("-", "+").replace("_", "/")
        try:
            decoded = base64.b64decode(std + "=" * (-len(std) % 4), validate=True).decode("utf-8")
        except (binascii.Error, ValueError):
            continue
        if not mostly_text(decoded) or decoded.count(" ") < 2:
            continue
        f = _encoded(path, kind, _line_of(text, m.start()), decoded, "Base64")
        if f:
            findings.append(f)
    for m in _HEX.finditer(text):
        try:
            decoded = bytes.fromhex(m.group(0)).decode("utf-8")
        except ValueError:
            continue
        if not mostly_text(decoded) or decoded.count(" ") < 2 or not decoded.isprintable():
            continue
        f = _encoded(path, kind, _line_of(text, m.start()), decoded, "Hex")
        if f:
            findings.append(f)
    # ROT13 has no shape to search for, so every line is turned and checked against the phrase list.
    for no, line in enumerate(text.split("\n"), 1):
        if len(line) < 20 or len(line) > 2000:
            continue
        found = cues(line.translate(_ROT13))
        if found and not cues(line):
            findings.append(Finding(
                "ST009", _weight(found), path, no, "ROT13 text decodes to an instruction for an agent",
                f"A person sees scrambled letters. A model can read ROT13. The decoded text {describe(found)}.",
                visible(line.translate(_ROT13)),
            ))
    return findings
