"""Data model: severities, findings and the report."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .util import safe

TITLE_LIMIT = 200


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _ORDER.index(self)

    def raised(self) -> "Severity":
        return _ORDER[min(self.rank + 1, len(_ORDER) - 1)]


_ORDER = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


class Kind(str, Enum):
    """How a file reaches an agent."""

    INSTRUCTIONS = "agent instructions"  # loaded by an agent on its own
    CONFIG = "agent config"  # read by an agent at startup
    DOCS = "docs"  # read when an agent or a person opens it
    OTHER = "other"


@dataclass
class Finding:
    rule: str
    severity: Severity
    path: str
    line: int
    title: str
    detail: str = ""
    excerpt: str = ""  # what was hidden, made visible and safe to print
    col: int = 0
    count: int = 1

    def __post_init__(self) -> None:
        # Every rule builds its findings here, so this is the one place that keeps the promise in the
        # README: whatever a rule copied out of a file, no invisible or control character gets into a report.
        self.title = safe(self.title)
        if len(self.title) > TITLE_LIMIT:
            self.title = self.title[: TITLE_LIMIT - 3] + "..."
        self.detail = safe(self.detail)
        self.excerpt = safe(self.excerpt)

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "col": self.col,
            "count": self.count,
            "title": self.title,
            "detail": self.detail,
            "excerpt": self.excerpt,
        }

    @property
    def where(self) -> str:
        return f"{self.line}:{self.col}" if self.col else str(self.line)

    @property
    def headline(self) -> str:
        return f'{self.title}: "{self.excerpt}"' if self.excerpt else self.title


@dataclass
class FileResult:
    path: str
    kind: Kind
    findings: list[Finding] = field(default_factory=list)


@dataclass
class Report:
    version: str
    root: str
    files: list[FileResult] = field(default_factory=list)
    files_read: int = 0
    skipped_binary: int = 0
    skipped_large: int = 0
    skipped_unreadable: int = 0
    skipped_folders: list[str] = field(default_factory=list)
    # (path, reason, note) for what was not read or not read in full. Reason is one of
    # "large", "unreadable", "special", "failed", "link" or "broken link".
    not_read: list[tuple[str, str, str]] = field(default_factory=list)
    errors: int = 0  # files that should have been read and were not: the scan is incomplete

    @property
    def findings(self) -> list[Finding]:
        return [f for fr in self.files for f in fr.findings]

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in reversed(_ORDER)}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def to_dict(self) -> dict:
        return {
            "tool": "subtext",
            "version": self.version,
            "root": self.root,
            "files_read": self.files_read,
            "skipped": {
                "binary": self.skipped_binary,
                "too_large": self.skipped_large,
                "unreadable": self.skipped_unreadable,
                "folders": self.skipped_folders,
                # The note is a few words for people, as in the text report. For a link it is the text of the link.
                "files": [{"path": p, "reason": r, "note": safe(n)} for p, r, n in self.not_read],
            },
            "incomplete": self.errors > 0,
            "counts": self.counts(),
            "files": [
                {"path": fr.path, "kind": fr.kind.value, "findings": [f.to_dict() for f in fr.findings]}
                for fr in self.files
                if fr.findings
            ],
        }
