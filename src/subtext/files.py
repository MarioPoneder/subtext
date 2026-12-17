"""Find the files to read and say how each one reaches an agent."""

from __future__ import annotations

import fnmatch
import os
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

# Files and folders that agents load on their own. Checked against each tool's documentation in
# December 2026; the pull request that added a name says where it comes from. Lower case throughout.
_INSTRUCTION_NAMES = {
    "claude.md", "claude.local.md", "agents.md", "agents.override.md", "agents.local.md", "agent.md", "gemini.md",
    "skill.md", "qwen.md", "warp.md", "crush.md", "crush.local.md", "replit.md", "review.md",
    ".cursorrules", ".windsurfrules", ".clinerules", ".roorules", ".roomodes", ".rules", ".goosehints",
    ".augment-guidelines", "copilot-instructions.md", "conventions.md", "guidelines.md", "global_rules.md",
    "airules.md", "llms.txt", "llms-full.txt",
}
# Roo Code and Cline read one rules file for each mode, such as .roorules-code.
_INSTRUCTION_PREFIXES = (".roorules-", ".clinerules-")
_INSTRUCTION_ENDINGS = (".instructions.md", ".prompt.md", ".chatmode.md", ".agent.md")
_INSTRUCTION_DIRS = (
    ".claude/commands/", ".claude/agents/", ".claude/skills/", ".claude/rules/", ".claude/output-styles/",
    ".claude/agent-memory/", ".claude/agent-memory-local/",
    ".cursor/rules/", ".cursor/commands/", ".cursor/skills/", ".cursor/agents/",
    ".grok/rules/", ".grok/skills/", ".grok/agents/",
    ".windsurf/rules/", ".windsurf/workflows/", ".windsurf/skills/",
    ".devin/rules/", ".devin/workflows/", ".devin/skills/", ".codeium/",
    ".clinerules/", ".cline/rules/", ".cline/workflows/", ".cline/skills/", ".cline/agents/", "cline/rules/", "cline/workflows/",
    ".roo/rules/", ".roo/rules-", ".roo/commands/", ".roo/skills/", ".roo/skills-",
    ".kilo/rules/", ".kilo/skills/", ".kilo/commands/", ".kilocode/rules/", ".kilocode/workflows/",
    ".kiro/steering/", ".kiro/skills/", ".kiro/agents/", ".amazonq/rules/", ".junie/", ".continue/rules/",
    ".augment/", ".crush/skills/", ".opencode/", ".qwen/skills/",
    ".github/instructions/", ".github/prompts/", ".github/chatmodes/", ".github/agents/", ".github/skills/",
    ".copilot/instructions/", ".copilot/agents/", ".copilot/skills/",
    ".codex/prompts/", ".codex/skills/", ".gemini/commands/", ".gemini/skills/", ".gemini/agents/",
    ".agents/", ".agent/rules/", ".agent/skills/", "skills/", "commands/", "agents/",
)
_CONFIG_NAMES = {
    ".mcp.json", "mcp.json", "claude_desktop_config.json", "plugin.json", "marketplace.json", "hooks.json",
    ".aider.conf.yml", "mcp-config.json", "mcp_config.json", "mcp_config.local.json", "cline_mcp_settings.json",
    "hooks.v1.json", "opencode.json", "opencode.jsonc", "kilo.jsonc", "crush.json", ".crush.json",
    "gemini-extension.json", "managed-settings.json", "managed-mcp.json",
}
_CONFIG_DIRS = (
    ".claude/", ".codex/", ".gemini/", ".cursor/", ".claude-plugin/", ".codex-plugin/", ".cursor-plugin/", ".plugin/",
    ".grok/", ".devin/", ".roo/", ".kiro/settings/", ".qwen/", ".amp/", ".opencode/", ".continue/",
    ".github/copilot/", ".github/hooks/", ".copilot/",
)

# Folders in the home directory that hold instructions agents load for every project.
USER_PATHS = (
    ".claude/CLAUDE.md", ".claude/skills", ".claude/commands", ".claude/agents", ".claude/rules",
    ".claude/plugins", ".claude/output-styles", ".claude/agent-memory",
    ".codex/AGENTS.md", ".codex/AGENTS.override.md", ".codex/prompts", ".codex/skills", ".codex/plugins",
    ".gemini/GEMINI.md", ".gemini/AGENTS.md", ".gemini/commands", ".gemini/extensions", ".gemini/skills",
    ".gemini/agents", ".gemini/config",
    ".cursor/rules", ".cursor/mcp.json", ".cursor/commands", ".cursor/skills", ".cursor/agents", ".cursor/hooks.json",
    ".grok/rules", ".grok/skills", ".grok/agents",
    ".codeium/windsurf/memories", ".codeium/windsurf/global_workflows", ".codeium/windsurf/skills",
    ".codeium/windsurf/mcp_config.json", ".devin/rules", ".devin/global_rules.md",
    ".config/devin/AGENTS.md", ".config/devin/skills", "AppData/Roaming/devin/AGENTS.md", "AppData/Roaming/devin/skills",
    ".copilot/copilot-instructions.md", ".copilot/instructions", ".copilot/agents", ".copilot/skills",
    ".copilot/mcp-config.json",
    ".cline/rules", ".cline/workflows", ".cline/skills", ".cline/agents", "Documents/Cline/Rules", "Documents/Cline/Workflows",
    ".roo/rules", ".roo/commands", ".roo/skills", ".kilo/skills", ".kilocode/rules",
    ".kiro/steering", ".kiro/skills", ".kiro/settings/mcp.json", ".qwen/QWEN.md", ".qwen/skills",
    ".junie/AGENTS.md", ".augment/rules", ".augment/user-guidelines.md", ".aider.conf.yml",
    ".agents/AGENTS.md", ".agents/skills", ".agents/commands", ".config/AGENTS.md", ".config/agents/skills",
    ".config/zed/AGENTS.md", "AppData/Roaming/Zed/AGENTS.md",
    ".config/opencode/AGENTS.md", ".config/opencode/skills", ".config/opencode/opencode.json",
    ".config/amp/AGENTS.md", ".config/amp/skills", ".config/crush/CRUSH.md", ".config/crush/skills",
    ".config/goose/.goosehints",
)


def classify(rel: str) -> Kind:
    """Classify a file by its path relative to the scan root, with forward slashes."""
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    padded = "/" + low
    suffix = os.path.splitext(name)[1]
    if name in _INSTRUCTION_NAMES or name.endswith(_INSTRUCTION_ENDINGS) or name.startswith(_INSTRUCTION_PREFIXES):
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


def decode(data: bytes) -> str | None:
    """Decode a text file. Returns None for binary data.

    UTF-8 first. UTF-16 and UTF-32 are recognised by their byte order mark, or by the zero
    bytes that plain text in those encodings is full of. Anything else without zero bytes is
    read as ASCII with every other byte replaced, so that an old encoding is not a place to
    hide markup or phrases.
    """
    for bom, name in ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
                      (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            try:
                return data.decode(name)
            except UnicodeDecodeError:
                return None
    if b"\x00" in data:
        head = data[:4096]
        if len(head) >= 8 and len(head) % 2 == 0:
            even, odd = head[0::2].count(0), head[1::2].count(0)
            for zeros, other, name in ((odd, even, "utf-16-le"), (even, odd, "utf-16-be")):
                if zeros > len(head) * 0.3 and other < len(head) * 0.02 and len(data) % 2 == 0:
                    try:
                        return data.decode(name)
                    except UnicodeDecodeError:
                        return None
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    # Control bytes mean this is not text in any common single-byte encoding.
    if sum(1 for b in data[:4096] if b < 9 or 13 < b < 32) > 0:
        return None
    # The encoding is unknown, so only the ASCII part can be trusted. Every other byte becomes U+FFFD.
    return data.decode("ascii", errors="replace")


def read_text(path: Path) -> tuple[str | None, str]:
    """Return (text, reason). Text is None when the file is skipped; reason says why."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return None, "large"
        data = path.read_bytes()
    except OSError:
        return None, "unreadable"
    text = decode(data)
    return (text, "") if text is not None else (None, "binary")
