"""Find the files to read and say how each one reaches an agent."""

from __future__ import annotations

import fnmatch
import os
import re
from pathlib import Path
from typing import Iterator

from .model import Kind

MAX_BYTES = 1_000_000

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "site-packages",
    ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", "target", "vendor",
    ".next", ".nuxt", ".gradle", ".idea", "coverage", ".obsidian",
}
_QUIET_DIRS = {".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox", ".idea"}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock")
SKIP_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "Cargo.lock", "go.sum"}

MARKDOWN_SUFFIXES = {".md", ".mdx", ".mdc", ".markdown"}
HTML_SUFFIXES = {".html", ".htm"}
CONFIG_SUFFIXES = {".json", ".jsonc", ".yaml", ".yml", ".toml"}
TEXT_SUFFIXES = {".txt", ".rst", ".adoc"}

_INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "skill.md",
    ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md", "conventions.md",
    "llms.txt", "llms-full.txt", ".goosehints", "guidelines.md",
}
_INSTRUCTION_DIRS = (
    ".claude/commands/", ".claude/agents/", ".claude/skills/", ".claude/rules/", ".claude/output-styles/",
    ".cursor/rules/", ".cursor/commands/", ".windsurf/rules/", ".clinerules/", ".roo/rules/", ".kiro/steering/",
    ".github/instructions/", ".github/prompts/", ".github/chatmodes/", ".github/agents/",
    ".codex/prompts/", ".codex/skills/", ".gemini/commands/", ".agents/", "skills/", "commands/", "agents/",
)
_CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "marketplace.json", "hooks.json",
    ".aider.conf.yml",
}
_CONFIG_DIRS = (".claude/", ".codex/", ".gemini/", ".cursor/", ".claude-plugin/", ".codex-plugin/")

# Folders in the home directory that hold instructions agents load for every project.
USER_PATHS = (
    ".claude/CLAUDE.md", ".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules",
    ".claude/plugins", ".claude/output-styles",
    ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/prompts", ".codex/skills", ".codex/plugins",
    ".gemini/GEMINI.md", ".gemini/commands", ".gemini/extensions",
    ".cursor/rules", ".cursor/mcp.json", ".cursor/commands",
    ".codeium/windsurf/memories",
    ".config/goose/.goosehints",
)


def classify(rel: str) -> Kind:
    """Classify a file by its path relative to the scan root, with forward slashes."""
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    padded = "/" + low
    suffix = os.path.splitext(name)[1]
    if name in _INSTRUCTION_NAMES or name.endswith((".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")):
        return Kind.INSTRUCTIONS
    if suffix in MARKDOWN_SUFFIXES | TEXT_SUFFIXES | {""} and any("/" + d in padded for d in _INSTRUCTION_DIRS):
        return Kind.INSTRUCTIONS
    if name in _CONFIG_NAMES:
        return Kind.CONFIG
    if suffix in CONFIG_SUFFIXES and any("/" + d in padded for d in _CONFIG_DIRS):
        return Kind.CONFIG
    if suffix in MARKDOWN_SUFFIXES | TEXT_SUFFIXES | HTML_SUFFIXES or name.startswith(("readme", "contributing")):
        return Kind.DOCS
    return Kind.OTHER


def is_markdown(rel: str, kind: Kind) -> bool:
    suffix = os.path.splitext(rel.lower())[1]
    if suffix in MARKDOWN_SUFFIXES:
        return True
    return kind is Kind.INSTRUCTIONS and suffix not in CONFIG_SUFFIXES | HTML_SUFFIXES


def is_html(rel: str) -> bool:
    return os.path.splitext(rel.lower())[1] in HTML_SUFFIXES


def is_config(rel: str) -> bool:
    return os.path.splitext(rel.lower())[1] in CONFIG_SUFFIXES


_TEXT_SUFFIXES = MARKDOWN_SUFFIXES | HTML_SUFFIXES | CONFIG_SUFFIXES | TEXT_SUFFIXES | {".svg", ".xml", ".ipynb"}


def in_agent_folder(rel: str) -> bool:
    """True for a path inside a dot-folder that belongs to an agent, such as .claude/commands/ or .roo/rules/."""
    padded = "/" + rel.lower()
    return any("/" + d in padded for d in _INSTRUCTION_DIRS + _CONFIG_DIRS if d.startswith("."))


def is_texty(rel: str) -> bool:
    """True when the file is text by what it is called or where it lies: a document, a config file, or an agent file.

    Such a file is never skipped as binary. One NUL byte is enough to make git, grep and a
    diff view call a file binary, and an agent reads the text around it all the same.

    An agent file is one that is named as such (CLAUDE.md, .cursorrules), or any instruction
    file in an agent's dot-folder, where a rules file needs no ending. A file without an
    ending in a folder that only happens to be called skills or commands may be a program.
    """
    name = rel.lower().rsplit("/", 1)[-1]
    if os.path.splitext(name)[1] in _TEXT_SUFFIXES or classify(name) in (Kind.INSTRUCTIONS, Kind.CONFIG):
        return True
    return classify(rel) in (Kind.INSTRUCTIONS, Kind.CONFIG) and in_agent_folder(rel)


_C1 = re.compile("[\x80-\x9f]")


class Text(str):
    """Decoded text that comes with a second reading of the same bytes.

    A file in UTF-16 is read as UTF-16. A reader that takes it for UTF-8 sees something else,
    and UTF-8 text put after a UTF-16 start shows up only in that reading. `also` holds it,
    and scan_text scans both.
    """

    also: str | None = None


def _both(text: str, data: bytes) -> str:
    other = data.replace(b"\x00", b"").decode("utf-8", errors="replace")
    if other.strip(chr(0xFFFD)) == text.strip(chr(0xFEFF)):
        return text  # plain ASCII in UTF-16: the two readings say the same
    out = Text(text)
    out.also = other
    return out


def walk(root: Path, excludes: list[str], include_all: bool = False, skipped: list[str] | None = None) -> Iterator[Path]:
    """Yield the files under root, in a stable order. Symlinks are not followed."""
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        here = Path(dirpath)
        keep = []
        for d in sorted(dirnames):
            rel = (here / d).relative_to(root).as_posix()
            if not include_all and d in SKIP_DIRS:
                if skipped is not None and d not in _QUIET_DIRS:
                    skipped.append(rel)
                continue
            if _excluded(rel + "/", excludes) or (here / d).is_symlink():
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in sorted(filenames):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file():
                continue
            if not include_all and (name in SKIP_NAMES or name.lower().endswith(SKIP_SUFFIXES)):
                continue
            if _excluded(rel, excludes):
                continue
            yield path


def _excluded(rel: str, excludes: list[str]) -> bool:
    for pattern in excludes:
        p = pattern.rstrip("/")
        if fnmatch.fnmatch(rel.rstrip("/"), p) or fnmatch.fnmatch(rel, pattern) or rel.startswith(p + "/"):
            return True
    return False


def decode(data: bytes, texty: bool = False) -> str | None:
    """Decode a text file. Returns None for binary data.

    UTF-8 first. UTF-16 and UTF-32 are recognised by their byte order mark, or by the zero
    bytes that plain text in those encodings is full of. Anything else is read as UTF-8 with
    each invalid byte replaced by U+FFFD, the way an agent's file reader does it, so that
    one bad byte or an old encoding is not a way to switch the character rules off.

    texty says the file is text by its name (see is_texty). Such a file is never binary:
    it is returned with its NUL bytes in place, and scan_text reports and removes them.
    """
    for bom, name in ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
                      (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            if name == "utf-16" and b"\x00" not in data[2:]:
                break  # every ASCII character has a zero byte in UTF-16, the line break too. This is not UTF-16.
            try:
                return _both(data.decode(name), data) if name == "utf-16" else data.decode(name)
            except UnicodeDecodeError:
                break  # the mark is wrong or the file is cut short: fall through and read what is there
    if b"\x00" in data:
        head = data[:4096]
        head = head[:len(head) - len(head) % 2]
        if len(head) >= 8:
            even, odd = head[0::2].count(0), head[1::2].count(0)
            for zeros, other, name in ((odd, even, "utf-16-le"), (even, odd, "utf-16-be")):
                if zeros > len(head) * 0.3 and other < len(head) * 0.02:
                    return _both(data.decode(name, errors="replace"), data)
        if not texty:
            return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Control bytes mean this is not text in any common single-byte encoding.
    if not texty and sum(1 for b in data[:4096] if b < 9 or 13 < b < 32) > 0:
        return None
    # In an encoding such as Shift JIS two bytes of neighbouring characters can happen to form a UTF-8 control
    # character from U+0080 to U+009F. In a file that is not UTF-8 those are no more to be trusted than the rest.
    return _C1.sub(chr(0xFFFD), data.decode("utf-8", errors="replace"))


def read_text(path: Path, texty: bool = False) -> tuple[str | None, str]:
    """Return (text, reason). Text is None when the file is skipped; reason says why."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None, "large"
        data = path.read_bytes()
    except OSError:
        return None, "unreadable"
    text = decode(data, texty)
    return (text, "") if text is not None else (None, "binary")
