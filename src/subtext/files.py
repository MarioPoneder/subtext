"""Find the files to read and say how each one reaches an agent."""

from __future__ import annotations

import fnmatch
import os
import re
import stat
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
_VCS_DIRS = {".git", ".hg", ".svn"}  # never entered: large, and nothing in them is a file of the working folder
# Skipped at the top of a repository, and ordinary names for a folder of commands, skills or agents.
_BUILD_NAMES = {"build", "dist", "target", "vendor", "coverage"}
# Written for an agent to fetch when asked, and long by design.
_LONG_BY_DESIGN = {"llms.txt", "llms-full.txt"}
_SETTINGS_NAMES = {"settings.json", "settings.local.json", "config.toml", "config.json", "config.yaml", "config.yml"}
SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock")
SKIP_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "uv.lock", "poetry.lock", "Cargo.lock", "go.sum"}

MARKDOWN_SUFFIXES = {".md", ".mdx", ".mdc", ".markdown"}
HTML_SUFFIXES = {".html", ".htm"}
CONFIG_SUFFIXES = {".json", ".jsonc", ".yaml", ".yml", ".toml", ".ipynb"}  # a notebook is a JSON file
TEXT_SUFFIXES = {".txt", ".rst", ".adoc"}

# Files and folders that agents load on their own. Checked against each tool's documentation in
# December 2026; the pull request that added a name says where it comes from. Lower case throughout.
_INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "gemini.md", "skill.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".roomodes", ".kilocodemodes", ".goosehints",
    ".augment-guidelines", "copilot-instructions.md", "conventions.md", "guidelines.md",
    "llms.txt", "llms-full.txt",
}
# Names that are also ordinary file names: docs/review.md, blog/agent.md, config/.rules. Their tools read them from
# the top of a repository, so they are agent files at the top of what is scanned and nowhere below it.
_TOP_NAMES = {"agent.md", "review.md", "replit.md", "warp.md", "crush.md", "crush.local.md", "qwen.md", ".rules"}
# The same, for a name that its tool reads from one folder.
_PLACED_NAMES = {
    "qwen.md": (".qwen/",), "crush.md": (".config/crush/",), "global_rules.md": (".codeium/windsurf/memories/",),
    "airules.md": (".idx/",),
}
# Roo Code and Cline read one rules file for each mode, such as .roorules-code. The mode is a plain word:
# .roorules-code.png is a picture.
_INSTRUCTION_MODES = re.compile(r"\.(?:roorules|clinerules)-[a-z0-9][a-z0-9_-]*")
_INSTRUCTION_ENDINGS = (".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")
_INSTRUCTION_DIRS = (
    ".claude/commands/", ".claude/agents/", ".claude/skills/", ".claude/rules/", ".claude/output-styles/",
    ".claude/agent-memory/", ".claude/agent-memory-local/",
    ".cursor/rules/", ".cursor/commands/", ".cursor/skills/", ".cursor/agents/",
    ".windsurf/rules/", ".windsurf/workflows/", ".windsurf/skills/",
    ".codeium/windsurf/memories/", ".codeium/windsurf/global_workflows/", ".codeium/windsurf/skills/",
    ".clinerules/", ".cline/rules/", ".cline/workflows/", ".cline/skills/", ".cline/agents/",
    "documents/cline/rules/", "documents/cline/workflows/",
    ".roo/rules/", ".roo/rules-", ".roo/commands/", ".roo/skills/", ".roo/skills-",
    ".kilocode/rules/", ".kilocode/workflows/",
    ".kiro/steering/", ".kiro/skills/", ".kiro/agents/", ".amazonq/rules/", ".continue/rules/",
    ".augment/rules/", ".augment/commands/", ".crush/skills/", ".qwen/skills/",
    ".opencode/agent/", ".opencode/agents/", ".opencode/command/", ".opencode/commands/", ".opencode/skill/", ".opencode/skills/",
    ".github/instructions/", ".github/prompts/", ".github/chatmodes/", ".github/agents/", ".github/skills/",
    ".copilot/instructions/", ".copilot/agents/", ".copilot/skills/",
    ".codex/prompts/", ".codex/skills/", ".gemini/commands/", ".gemini/skills/", ".gemini/agents/",
    ".agents/", ".agent/rules/", ".agent/skills/", ".agent/workflows/", "skills/", "commands/", "agents/",
)
_CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "marketplace.json", "hooks.json",
    ".aider.conf.yml", "mcp-config.json", "mcp_config.json", "mcp_config.local.json", "cline_mcp_settings.json",
    "opencode.json", "opencode.jsonc", "crush.json", ".crush.json",
    "gemini-extension.json", "managed-settings.json", "managed-mcp.json",
}
_CONFIG_DIRS = (
    ".claude/", ".codex/", ".gemini/", ".cursor/", ".claude-plugin/", ".codex-plugin/", ".cursor-plugin/", ".plugin/",
    ".roo/", ".kiro/settings/", ".qwen/", ".amp/", ".opencode/", ".continue/",
    ".github/copilot/", ".github/hooks/", ".copilot/",
)

# Folders in the home directory that hold instructions agents load for every project.
USER_PATHS = (
    ".claude/CLAUDE.md", ".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules",
    ".claude/plugins", ".claude/output-styles", ".claude/agent-memory",
    ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/prompts", ".codex/skills", ".codex/plugins",
    ".gemini/GEMINI.md", ".gemini/commands", ".gemini/extensions", ".gemini/skills",
    ".gemini/agents", ".gemini/config",
    ".cursor/rules", ".cursor/mcp.json", ".cursor/commands", ".cursor/skills", ".cursor/agents", ".cursor/hooks.json",
    ".codeium/windsurf/memories", ".codeium/windsurf/global_workflows", ".codeium/windsurf/skills",
    ".codeium/windsurf/mcp_config.json",
    ".copilot/copilot-instructions.md", ".copilot/instructions", ".copilot/agents", ".copilot/skills",
    ".copilot/mcp-config.json",
    ".cline/rules", ".cline/workflows", ".cline/skills", ".cline/agents", "Documents/Cline/Rules", "Documents/Cline/Workflows",
    ".roo/rules", ".roo/commands", ".roo/skills", ".kilocode/rules",
    ".kiro/steering", ".kiro/skills", ".kiro/settings/mcp.json", ".qwen/QWEN.md", ".qwen/skills",
    ".junie/AGENTS.md", ".augment/rules", ".augment/user-guidelines.md", ".aider.conf.yml",
    ".agents/AGENTS.md", ".agents/skills", ".agents/commands", ".config/AGENTS.md", ".config/agents/skills",
    ".config/zed/AGENTS.md", "AppData/Roaming/Zed/AGENTS.md",
    ".config/opencode/AGENTS.md", ".config/opencode/skills", ".config/opencode/opencode.json",
    ".config/amp/AGENTS.md", ".config/amp/skills", ".config/crush/CRUSH.md", ".config/crush/skills",
    ".config/goose/.goosehints",
)


_CHECKOUTS = re.compile(r"(?:^|(?<=/))\.claude/worktrees/[^/]+/")


def _tree(low: str) -> str:
    """The path inside the innermost checkout that an agent keeps under .claude/worktrees/.

    Such a folder is a whole working tree, with its own README, package.json and node_modules.
    It is not agent config, so a file in it is classified by where it lies in that tree.
    """
    end = 0
    for m in _CHECKOUTS.finditer(low):
        end = m.end()
    return low[end:]


def classify(rel: str) -> Kind:
    """Classify a file by its path relative to the scan root, with forward slashes."""
    low = _tree(rel.lower())
    name = low.rsplit("/", 1)[-1]
    padded = "/" + low
    suffix = os.path.splitext(name)[1]
    if name in _INSTRUCTION_NAMES or name.endswith(_INSTRUCTION_ENDINGS) or _INSTRUCTION_MODES.fullmatch(name):
        return Kind.INSTRUCTIONS
    if (name in _TOP_NAMES and "/" not in low) or any(padded.endswith("/" + d + name) for d in _PLACED_NAMES.get(name, ())):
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
    padded = "/" + _tree(rel.lower())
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


def loads_itself(rel: str) -> bool:
    """True for a file that an agent picks up because of its name or the dot-folder it sits in.

    These are read even inside folders that are skipped by default. An agent that opens a
    file in node_modules/some-package also loads the CLAUDE.md or AGENTS.md next to it.
    rel is the path below the skipped folder: a dot-folder above it says nothing about what
    lies in it, and .claude/skills/pdf/node_modules is as much a skipped folder as any other.
    """
    low = "/" + _tree(rel.lower())
    name = low.rsplit("/", 1)[-1]
    if name in _INSTRUCTION_NAMES or name.endswith((".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")):
        return True
    if classify(rel) not in (Kind.INSTRUCTIONS, Kind.CONFIG):
        return False
    return any("/" + d in low for d in _INSTRUCTION_DIRS + _CONFIG_DIRS if d.startswith("."))


def skipped_by_default(rel: str) -> bool:
    """True for a path that a folder scan would leave out: lock files, minified files, and what sits in a skipped folder.

    Used for a list of changed files, so that the list is treated like the folder it came from.
    """
    parts = rel.split("/")
    name = parts[-1]
    if name in SKIP_NAMES or name.lower().endswith(SKIP_SUFFIXES):
        return True
    return any(part in SKIP_DIRS for part in parts[:-1]) and not loads_itself(rel)


def is_named_agent_file(rel: str) -> bool:
    """True for a file that an agent loads whole and on its own, and that has no reason to be large.

    That is a file named as an agent file (CLAUDE.md, .mcp.json), an instruction file in an
    agent's dot-folder, and the agent's own settings there. It is not every JSON file beside
    them, since those folders hold indexes and caches, not a text file in a folder that only
    happens to be called agents or commands, and not llms.txt, which is long by design.
    """
    name = rel.lower().rsplit("/", 1)[-1]
    if name in _LONG_BY_DESIGN:
        return False
    kind = classify(rel)
    if name in _TOP_NAMES or name in _PLACED_NAMES:
        return kind is Kind.INSTRUCTIONS  # review.md is such a file at the top of the scan and not in docs/
    if classify(name) in (Kind.INSTRUCTIONS, Kind.CONFIG):
        return True
    if kind is Kind.INSTRUCTIONS:
        return in_agent_folder(rel)
    return kind is Kind.CONFIG and name in _SETTINGS_NAMES


def holds_instructions(rel: str) -> bool:
    """True when a Markdown file in this folder would be an agent instruction file."""
    return bool(rel) and classify(rel + "/x.md") is Kind.INSTRUCTIONS


def is_agent_folder(rel: str) -> bool:
    """True when this folder holds agent instructions or agent config, itself or in a folder below it.

    .claude/skills is one, and so is .github, because .github/instructions is.
    """
    if holds_instructions(rel) or classify(rel + "/x.json") is Kind.CONFIG:
        return True
    tail = "/" + _tree(rel.lower() + "/")
    for known in _INSTRUCTION_DIRS + _CONFIG_DIRS:
        parts = known.rstrip("/").split("/")
        if known.startswith(".") and any(tail.endswith("/" + "/".join(parts[:k]) + "/") for k in range(1, len(parts))):
            return True
    return False


def _is_link(entry: os.DirEntry) -> bool:
    """True for a symlink and, on Windows, for a junction or any other reparse point."""
    if entry.is_symlink():
        return True
    if os.name != "nt":
        return False
    try:
        attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    except OSError:
        return False
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def link_text(path: str) -> str:
    """What a link says it points to, as it is stored in the link. Empty when that cannot be read."""
    try:
        return os.readlink(path).replace(os.sep, "/")
    except (OSError, ValueError):
        return ""


def _role(rel: str) -> tuple:
    """What a folder at this path is to an agent. Two links to one folder are both followed when this differs."""
    return (classify(rel + "/x.md"), classify(rel + "/x.json"), is_agent_folder(rel), in_agent_folder(rel + "/x"))


def is_regular(path: Path) -> bool:
    """True for a regular file. False for anything else, and for a path that cannot be looked at."""
    try:
        return stat.S_ISREG(os.stat(path).st_mode)
    except (OSError, ValueError):
        return False


def walk(root: Path, excludes: list[str], include_all: bool = False, skipped: list[str] | None = None,
         links: list[tuple[str, str, str]] | None = None, boundary: Path | None = None) -> Iterator[Path]:
    """Yield the files under root, in a stable order.

    A link is followed when what it points to is inside the scanned folder (boundary, or
    root when none is given). A link that leaves it is not followed, whether or not there
    is anything where it points. What was not read is added to links as (relative path,
    reason, note): "outside" for a link that leaves the folder and "broken" for one that
    points at nothing inside it, both with the text of the link; "unreadable" for a folder
    that cannot be listed or an entry that cannot be looked at; "special" for a pipe, a
    socket or a device, which is never opened.

    Folders that are skipped by default are named in skipped. They are still searched for
    the few files an agent loads by name (see loads_itself); nothing else in them is read.

    A folder that is reached through two links is entered through both when the two paths
    mean different things to an agent, so what is found does not depend on which comes first.
    """
    if is_regular(root):
        yield root
        return
    if not os.path.isdir(root):
        # Named by the user and neither a file nor a folder: a pipe, a device, or something that cannot be looked at.
        try:
            os.lstat(root)
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError:
            note = ""
        else:
            note = "not a file or a folder"
        if links is not None:
            links.append((".", "unreadable", note))
        return
    try:
        fence = (boundary or root).resolve()
    except (OSError, RuntimeError):
        fence = (boundary or root).absolute()
    try:
        followed: set[tuple] = {(root.resolve(), False, _role(""))}
    except (OSError, RuntimeError):
        followed = set()
    # (folder, path shown before its entries, only files loaded by name, where the path below the skipped folder starts)
    stack: list[tuple[str, str, bool, int]] = [(os.fspath(root), "", False, 0)]
    while stack:
        here, prefix, names_only, start = stack.pop()
        try:
            with os.scandir(here) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            if links is not None:
                links.append((prefix.rstrip("/") or ".", "unreadable", "folder"))
            continue
        below: list[tuple[str, str, bool, int]] = []
        for entry in entries:
            rel = prefix + entry.name
            inner = rel[start:]  # in a skipped folder, the path below it
            out = _excluded(rel, excludes) or _excluded(rel + "/", excludes)
            target = None
            if _is_link(entry):
                wanted = links is not None and not out and (not names_only or loads_itself(inner) or is_agent_folder(inner))
                try:
                    target = Path(entry.path).resolve(strict=True)
                except (OSError, RuntimeError):
                    # Nothing can be read through this link. Where it would lead is worked out from its text alone,
                    # so that a report does not say whether a path outside the scanned folder exists.
                    try:
                        loose = Path(entry.path).resolve()
                    except (OSError, RuntimeError):
                        loose = fence
                    if wanted:
                        outside = loose != fence and fence not in loose.parents
                        links.append((rel, "outside" if outside else "broken", link_text(entry.path)))
                    continue
                if target != fence and fence not in target.parents:
                    if wanted:
                        links.append((rel, "outside", link_text(entry.path)))
                    continue
            try:
                is_dir, is_file = entry.is_dir(), entry.is_file()
            except OSError:
                if links is not None and not out and (not names_only or loads_itself(inner) or is_agent_folder(inner)):
                    links.append((rel, "unreadable", ""))
                continue
            if is_dir:
                if _excluded(rel + "/", excludes):
                    continue
                skip = not include_all and entry.name in SKIP_DIRS
                if skip and entry.name in _VCS_DIRS:
                    continue
                if skip and entry.name in _BUILD_NAMES and holds_instructions(inner.rsplit("/", 1)[0] if "/" in inner else ""):
                    skip = False  # commands/build/ is a folder of commands, not build output
                inside = len(rel) + 1 if skip else start
                if target is not None:
                    # A link to a folder is followed once for each thing the path can mean to an agent, and once
                    # more when it was first reached in a skipped folder, where nearly nothing is read. That is a
                    # fixed number of times, so a loop of links ends.
                    role = _role("" if skip else inner)
                    if (target, False, role) in followed or (target, names_only or skip, role) in followed:
                        continue
                    followed.add((target, names_only or skip, role))
                if skip and not names_only and skipped is not None and entry.name not in _QUIET_DIRS:
                    skipped.append(rel)
                below.append((entry.path, rel + "/", names_only or skip, inside))
            elif is_file:
                if not include_all and (entry.name in SKIP_NAMES or entry.name.lower().endswith(SKIP_SUFFIXES)):
                    continue
                if _excluded(rel, excludes) or (names_only and not loads_itself(inner)):
                    continue
                yield Path(entry.path)
            elif links is not None and not out and (not names_only or loads_itself(inner)):
                links.append((rel, "special", ""))
        stack.extend(reversed(below))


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


def read_text(path: Path, texty: bool = False, head: bool = False) -> tuple[str | None, str]:
    """Return (text, reason). Reason is empty when the whole file was read.

    "binary": not text, nothing read. "large": over MAX_BYTES. With head, the text is the
    start of the file up to the last line that fits; without it, nothing is read.
    "unreadable (ErrorName)": the file could not be opened or read, or is a pipe or a device. "gone": it was there when
    the folder was listed and is not any more, which is nobody's fault.
    """
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            return None, "unreadable (not a regular file)"  # a pipe would block and a device never ends
        large = info.st_size > MAX_BYTES
        if large and not head:
            return None, "large"
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None, "gone"
    except OSError as exc:
        return None, f"unreadable ({type(exc).__name__})"
    if len(data) > MAX_BYTES:  # also catches a file that grew, or one whose size was not known
        large = True
        data = data[:MAX_BYTES]
        data = data[:data.rfind(b"\n") + 1] or data
    text = decode(data, texty)
    if text is None:
        return None, "binary"
    return text, "large" if large else ""
