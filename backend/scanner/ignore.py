"""False-positive suppression and baseline ignore rules (`.brahmastraignore`)."""

from __future__ import annotations

import fnmatch
from pathlib import Path

from .models import Finding


class IgnoreRules:
    """Loads `.brahmastraignore` patterns (check IDs, fingerprints, or path globs)."""

    def __init__(self, patterns: list[str] | None = None) -> None:
        self.patterns = [p.strip() for p in (patterns or []) if p.strip() and not p.strip().startswith("#")]

    @classmethod
    def from_file(cls, path: Path) -> "IgnoreRules":
        if not path.is_file():
            return cls([])
        return cls(path.read_text(encoding="utf-8", errors="replace").splitlines())

    def is_ignored(self, finding: Finding) -> bool:
        for pat in self.patterns:
            if pat == finding.fingerprint or pat == finding.id:
                return True
            if fnmatch.fnmatch(finding.target, pat) or fnmatch.fnmatch(finding.id, pat):
                return True
        return False

    def filter_findings(self, findings: list[Finding]) -> tuple[list[Finding], int]:
        kept: list[Finding] = []
        suppressed = 0
        for f in findings:
            if self.is_ignored(f):
                suppressed += 1
            else:
                kept.append(f)
        return kept, suppressed
