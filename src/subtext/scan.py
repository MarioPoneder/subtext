"""Run every rule over every file."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from . import __version__
from .extra_chars import ExtraScan, scan_trailing
from .files import (MAX_BYTES, USER_PATHS, _excluded, classify, is_agent_folder, is_config, is_html, is_markdown,
                    is_named_agent_file, is_regular, is_texty, link_text, read_text, skipped_by_default, walk)
from .markup_rules import mask_code, scan_base64, scan_markup, scan_phrases
from .model import FileResult, Finding, Kind, Report, Severity
from .notebook import scan_notebook
from .unicode_rules import UnicodeScan
from .util import plural, safe

_AGENT_DIRS = ("/.claude/", "/.codex/", "/.cursor/", "/.gemini/", "/.github/", "/.windsurf/", "/.roo/", "/.kiro/",
               "/.clinerules/", "/.agents/", "/.claude-plugin/", "/.codex-plugin/", "/.cursor-plugin/",
               "/.codeium/", "/.cline/", "/.kilocode/", "/.idx/", "/.amazonq/", "/.junie/", "/.continue/",
               "/.augment/", "/.crush/", "/.opencode/", "/.qwen/", "/.copilot/", "/.agent/", "/.amp/")
_AUTOLOADED = "An agent loads this file on its own, so the severity is raised one step."
_AS_UTF8 = "Found when the file is read as UTF-8, which is how a reader sees it that does not take it for UTF-16."
# From a second reading of the same bytes only findings that show text are taken. Read the wrong way, a file is
# noise, and noise has stray control characters and odd letters in it.
_TEXT_RULES = {"ST001", "ST006", "ST007", "ST008", "ST009", "ST010", "ST011"}
BINARY_SHARE = 0.05  # this share of NUL and control characters, and the file is said to be no text, whatever its name
# How common binary formats begin, as they look once the bytes are read as UTF-8: gzip, PNG, zip, PDF, ELF, GIF,
# SQLite, a binary property list, WebAssembly.
_MAGIC = ("\x1f" + chr(0xFFFD) + "\x08", chr(0xFFFD) + "PNG\r\n", "PK\x03\x04", "%PDF-", "\x7fELF", "GIF8",
          "SQLite format 3\x00", "bplist0", "\x00asm")


def scan_text(rel: str, text: str, kind: Kind | None = None) -> list[Finding]:
    """Scan one file's text. rel is the path used for classification and in the report."""
    kind = kind or classify(rel)
    markdown = is_markdown(rel, kind)
    html = is_html(rel)
    config = is_config(rel)

    code = kind is Kind.OTHER and not config and not rel.lower().endswith((".txt", ".log", ".csv", ".svg", ".xml"))
    also = getattr(text, "also", None)
    # A picture or an archive under a text name is full of NUL and control characters, and is reported as what it
    # is. That is one more finding and never fewer: whoever writes a file decides how it starts and what share of
    # it is noise, so neither may switch a rule off. The escape character is left out of the count: a log with
    # colours in it is text.
    sample = text[:8192]
    odd = sum(1 for ch in sample if (ch < " " and ch not in "\t\n\r\f\v\x1b") or ch == "\x7f") if not sample.isprintable() else 0
    damaged = odd + sample.count(chr(0xFFFD))  # bytes that were not UTF-8 count too, once there are control characters
    binary = not code and (odd > len(sample) * BINARY_SHARE or (odd >= 3 and damaged > len(sample) * 2 * BINARY_SHARE)
                           or (damaged > 0 and sample.startswith(_MAGIC)))
    # NUL bytes come out first. An agent reads the text around them, so the rules must see it joined up.
    nul = text.count("\x00")
    nul_line = text.count("\n", 0, text.index("\x00")) + 1 if nul else 0
    if nul:
        text = text.replace("\x00", "")
    uni = UnicodeScan(rel, escapes=config or kind is Kind.CONFIG, entities=markdown or html,
                      controls=not code, code=code)
    masked = mask_code(text).split("\n") if markdown and "&" in text else None
    for no, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line.isascii() or "\\" in line or "&" in line or not line.isprintable():
            uni.line(no, line, masked[no - 1] if masked and not config else None)
    findings = uni.finish()
    if binary:
        findings.append(Finding(
            "ST005", Severity.MEDIUM, rel, 1, "Binary content in a file with a text name",
            f"About {round(100 * damaged / len(sample))} in 100 of its first characters are NUL bytes, control characters or "
            "bytes that are not UTF-8, so this is a picture, an archive or other data, or text in an encoding subtext "
            "does not know. subtext looked through it for hidden text all the same.",
        ))
    if nul and not code:
        findings.append(Finding(
            "ST005", Severity.HIGH, rel, nul_line, f"{plural(nul, 'NUL byte')} in a text file",
            "One NUL byte makes git, grep and most diff views treat the whole file as binary and show none of it. "
            "An agent still reads the text. subtext read the file with the NUL bytes taken out.",
            "", 0, nul,
        ))
    extra = ExtraScan(rel, code)
    for no, line in enumerate(text.split("\n"), 1):
        if not line.isascii():
            extra.line(no, line)
    findings += extra.finish()
    if not code:
        findings += scan_trailing(rel, text)
    findings += scan_markup(rel, kind, text, markdown, html, svg=rel.lower().endswith(".svg"))
    if rel.lower().endswith(".ipynb"):
        findings += scan_notebook(rel, kind, text)
    if kind is Kind.CONFIG and not markdown:
        # Agent config is read by an agent and seldom by a person, so its strings and comments get the phrase check.
        findings += scan_phrases(rel, text)
    if markdown or config or kind in (Kind.INSTRUCTIONS, Kind.CONFIG):
        findings += scan_base64(rel, kind, text, markdown)

    if kind in (Kind.INSTRUCTIONS, Kind.CONFIG):
        for f in findings:
            # Low findings exist only because the file is an agent file; they stay low.
            if f.rule in ("ST006", "ST008", "ST009") and f.severity is Severity.LOW:
                continue
            # Visible instructions are what these files are for, and ST011 is matched by phrase.
            if f.rule == "ST011":
                continue
            if f.severity is not Severity.CRITICAL:
                f.severity = f.severity.raised()
                f.detail = (f.detail + " " + _AUTOLOADED).strip()
    if also:
        mine = {(f.rule, f.line, f.title, f.excerpt) for f in findings}
        for f in scan_text(rel, also, kind):
            shows_text = f.rule in _TEXT_RULES or f.title.startswith("Hidden message")
            if shows_text and (f.rule, f.line, f.title, f.excerpt) not in mine:
                f.detail = (f.detail + " " + _AS_UTF8).strip()
                findings.append(f)
    findings.sort(key=lambda f: (-f.severity.rank, f.line, f.rule))
    return findings


_KIND_RANK = {Kind.OTHER: 0, Kind.DOCS: 1, Kind.CONFIG: 2, Kind.INSTRUCTIONS: 3}
_AGENT_KINDS = (Kind.INSTRUCTIONS, Kind.CONFIG)


def _real(path: Path) -> Path:
    """The path with its links followed. A link that points at itself has no such path, and is returned as it is."""
    try:
        return path.resolve()
    except (OSError, RuntimeError):  # RuntimeError is what Python 3.11 and 3.12 raise for a loop of links
        return path.absolute()


def _kind(rel: str, path: Path) -> Kind:
    """Classify with the folders above the root too, so `subtext scan .claude/skills` still knows what it is reading."""
    kind = classify(rel)
    if kind in (Kind.DOCS, Kind.OTHER):
        for full in (os.path.abspath(path).replace(os.sep, "/"), _real(path).as_posix()):
            starts = [i for d in _AGENT_DIRS if (i := full.find(d)) != -1]
            if starts:
                above = classify(full[min(starts) + 1:])
                kind = above if _KIND_RANK[above] > _KIND_RANK[kind] else kind
    return kind


def _tilde(path: str, home: Path) -> str:
    """Write a path under the home folder with ~, so a shared report does not carry the user name."""
    base = home.as_posix().rstrip("/")
    return "~" + path[len(base):] if base and (path == base or path.startswith(base + "/")) else path


def _listable(folder: Path) -> bool:
    try:
        with os.scandir(folder):
            return True
    except OSError:
        return False


def _unread(path: str, title: str, detail: str) -> Finding:
    return Finding("ST015", Severity.HIGH, path, 1, title, detail)


def run(
    roots: list[Path],
    excludes: list[str] | None = None,
    ignore: set[str] | None = None,
    include_all: bool = False,
    user: bool = False,
    home: Path | None = None,
    listed: bool = False,
    missing_ok: bool = False,
) -> Report:
    """Scan the roots and return a report.

    With listed, the roots are a list of files somebody else drew up, such as the files a pull
    request changed. They are then treated like the folder they came from, which is the current
    one: the default skips and the exclude patterns apply to each, a name that leads out of the
    folder is not read, and a file that an agent file links to is read under that name. A name
    that does not exist was not read, and the scan is incomplete. With missing_ok the caller says
    that the list names deleted files too, and such a name is noted and passed over.
    """
    excludes = excludes or []
    ignore = ignore or set()
    home = home or Path(os.path.expanduser("~"))
    names = [_real(r).name or "/" for r in roots]
    report = Report(version=__version__, root=", ".join(names) if len(names) <= 3 else f"{len(names)} paths")
    extra: dict[str, tuple[Kind, list[Finding]]] = {}  # findings about a path that is not a file that was read

    def unread(shown: str, kind: Kind, finding: Finding) -> None:
        if "ST015" not in ignore:
            extra.setdefault(shown, (kind, []))[1].append(finding)

    def note_links(links: list[tuple[str, str, str]], prefix: str, base: Path, top: str = ".") -> None:
        for rel, why, note in links:
            shown = top if rel == "." else prefix + rel
            note = _tilde(note, home)
            kind = _kind(rel, base / rel)
            if why == "unreadable":
                report.not_read.append((shown, "unreadable", note))
                report.skipped_unreadable += 1
                report.errors += 1
            elif why == "special":
                # A pipe, a socket or a device. It is never opened: a pipe would block the scan for good.
                if kind not in _AGENT_KINDS:
                    continue
                report.not_read.append((shown, "special", ""))
                report.errors += 1
                unread(shown, kind, _unread(
                    shown, "An agent file is not a regular file",
                    "It is a pipe, a socket or a device, and subtext does not open those. An agent that reads it gets "
                    "whatever is written to the other end at that moment, and nothing of that was checked.",
                ))
            elif why == "broken":
                report.not_read.append((shown, "broken link", safe(note)))
            else:
                # What lies behind the link is not known, so the scan is incomplete. The text of the link is shown as
                # it is stored. Where it leads on this machine, and whether anything is there, is not.
                report.not_read.append((shown, "link", safe(note)))
                report.errors += 1
                if kind in _AGENT_KINDS or is_agent_folder(rel):
                    unread(shown, kind if kind in _AGENT_KINDS else Kind.INSTRUCTIONS, _unread(
                        shown, "An agent file or folder is a link that leaves the scanned folder",
                        (f"The link reads {safe(note)}. " if note else "") + "subtext does not follow a link out of the "
                        "folder it was asked to scan. An agent can, some of them after asking once. Nothing behind the "
                        "link was checked, so scan the target as well.",
                    ))

    targets: list[tuple[Path, Path, str]] = []  # (root, file, prefix shown before the relative path)
    many = len(roots) > 1
    here = _real(Path.cwd())
    wanted: set[Path] = set()  # the listed names that are read
    for root in roots:
        if listed:
            # A list is treated like the folder it came from, and a folder scan reads nothing outside it. For a
            # list that folder is the current one, which is where the names in a diff start from.
            named = root.as_posix()
            linked = os.path.islink(root)
            if linked:
                try:
                    target = root.resolve(strict=True)
                except (OSError, RuntimeError):
                    report.not_read.append((named, "broken link", ""))
                    continue
            else:
                target = _real(root)
            if target != here and here not in target.parents:
                if linked:
                    note_links([(named, "outside", link_text(os.fspath(root)))], "", Path("."))
                else:
                    report.not_read.append((named, "outside", ""))
                    report.errors += 1
                continue
            if not os.path.lexists(root):
                # git writes a name with a line break or an unusual character as "a\nb" in a list without -z.
                # No file has that name, and passing it over would pass over the file it stands for.
                if missing_ok and not (named.startswith('"') and named.endswith('"')):
                    report.not_read.append((named, "deleted", ""))
                else:
                    report.not_read.append((named, "missing", ""))
                    report.errors += 1
                continue
            wanted.add(root)
        if root.is_file() and not root.is_absolute():
            # A file named by a relative path keeps that path, so the exclude patterns and the default skips can see it.
            named = root.as_posix()
            if _excluded(named, excludes) or (listed and not include_all and skipped_by_default(named)):
                continue
        prefix = (root.as_posix().rstrip("/") + "/") if many and not is_regular(root) else ""
        links: list[tuple[str, str, str]] = []
        for path in walk(root, excludes, include_all, report.skipped_folders, links):
            targets.append((root, path, prefix))
        note_links(links, prefix, root, prefix.rstrip("/") or root.name or ".")
    if wanted:
        # A full scan reads a file under the name that makes it an agent file, when a link gives it one:
        # AGENTS.md -> docs/a.md. A list that names docs/a.md must come to the same verdict, so the folder is
        # walked for other names of the listed files. Nothing but the listed files is read.
        same: set[tuple[int, int]] = set()
        for root in wanted:
            try:
                st = os.stat(root)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and st.st_ino:
                same.add((st.st_dev, st.st_ino))
        top = Path(".")
        for path in walk(top, excludes, include_all) if same else ():
            try:
                st = os.stat(path)
            except OSError:
                continue
            if (st.st_dev, st.st_ino) in same and classify(path.relative_to(top).as_posix()) in _AGENT_KINDS:
                targets.append((top, path, ""))
    if user:
        closed: set[str] = set()
        for rel in USER_PATHS:
            base = home / rel
            try:
                os.stat(base)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                # A folder above it does not let anyone look inside. Name the highest one that does not, once.
                parts = rel.split("/")
                at = next((k for k in range(1, len(parts)) if not _listable(home.joinpath(*parts[:k]))), len(parts) - 1)
                closed.add("/".join(parts[:at]))
                continue
            links = []
            for path in walk(base, excludes, include_all, None, links, boundary=home):
                targets.append((home, path, "~/"))
            note_links([(r if r == "." else f"{rel}/{r}", why, note) for r, why, note in links], "~/", home, "~/" + rel)
        note_links([(rel, "unreadable", "folder") for rel in sorted(closed)], "~/", home)

    # A file can be reached twice, by its own path and through a link. It is scanned once, under the
    # name that makes it an agent file if there is one, because that is the name an agent loads it by.
    chosen: dict[Path, tuple[int, str, Kind]] = {}
    for i, (root, path, _prefix) in enumerate(targets):
        if path == root:
            # The path as it was given, when it is relative: `subtext scan docs/a.md src/a.md` must tell the two apart,
            # and .claude/commands/x.md is an agent file only with its folders.
            rel = path.name if root.is_absolute() else root.as_posix()
        else:
            rel = path.relative_to(root).as_posix()
        kind = _kind(rel, path)
        real = _real(path)
        if real not in chosen or _KIND_RANK[kind] > _KIND_RANK[chosen[real][2]]:
            chosen[real] = (i, rel, kind)

    for i, rel, kind in sorted(chosen.values()):
        root, path, prefix = targets[i]
        shown = prefix + rel
        agent = kind in _AGENT_KINDS
        findings: list[Finding] = []
        text, reason = read_text(path, is_texty(rel), head=kind is not Kind.OTHER)
        if reason == "binary":
            report.skipped_binary += 1
            continue
        if reason == "gone":
            continue
        if reason.startswith("unreadable"):
            report.skipped_unreadable += 1
            report.errors += 1
            report.not_read.append((shown, "unreadable", reason[len("unreadable"):].strip(" ()")))
            if agent:
                unread(shown, kind, _unread(
                    shown, "An agent file could not be read",
                    f"Opening it failed ({reason[len('unreadable'):].strip(' ()')}). An agent that can open it loads "
                    "it on its own, and nothing in it was checked.",
                ))
            continue
        if reason == "large":
            report.skipped_large += 1
            report.not_read.append((shown, "large", "start read" if text is not None else ""))
            if text is not None:
                # A document or an agent file is one that subtext says it reads. The part past the limit was not
                # read, so this is no complete scan. A file of another kind over the limit is left out whole, as a
                # binary file is, and is only named.
                report.errors += 1
            # Not for every file that counts as an agent file: plugin indexes, transcripts and documentation
            # dumps run to megabytes. Only for what an agent loads whole and on its own.
            if is_named_agent_file(rel) and "ST015" not in ignore:
                findings.append(_unread(
                    shown, f"Only the first {MAX_BYTES // 1_000_000} MB of an agent file was read",
                    "An agent loads this file on its own. Padding a file past the size limit is the cheapest way to "
                    "get text past a scanner, and no instruction file needs to be this long. The rest was not checked.",
                ))
            if text is None:
                continue
        try:
            findings += [f for f in scan_text(rel, text, kind) if f.rule not in ignore]
            report.files_read += 1
        except Exception as exc:  # noqa: BLE001  one file must never stop the scan of the rest
            report.errors += 1
            report.not_read.append((shown, "failed", type(exc).__name__))
            if agent and "ST015" not in ignore:
                findings.append(_unread(
                    shown, "subtext failed on an agent file",
                    f"A rule raised {type(exc).__name__} and the file was not checked. This is a bug in subtext: "
                    "please report it with the file, if you can share it.",
                ))
        for f in findings:
            f.path = shown
        if findings:
            report.files.append(FileResult(shown, kind, findings))
    for shown, (kind, findings) in extra.items():
        report.files.append(FileResult(shown, kind, findings))
    report.files.sort(key=lambda fr: (-max(f.severity.rank for f in fr.findings), fr.path))
    return report
