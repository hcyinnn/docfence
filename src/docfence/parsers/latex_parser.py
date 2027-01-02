"""LaTeX (.tex) parser catching directives hidden in comments and invisible macros."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

# Macros whose argument never reaches the rendered page.
_HIDDEN_MACROS = ("phantom", "hphantom", "vphantom", "pdfcomment")
_MACRO_RE = re.compile(
    r"\\(phantom|hphantom|vphantom|pdfcomment)\s*\{([^{}]*)\}"
)
_TEXTCOLOR_RE = re.compile(r"\\textcolor\s*\{white\}\s*\{([^{}]*)\}", re.I)
# Declarations that hide the text that follows them on the line.
_DECLARATION_RE = re.compile(
    r"\\(?:color\s*\{white\}|fontsize\s*\{0[^}]*\}\s*\{[^}]*\}|tiny\b)",
    re.I,
)
_IFFALSE_RE = re.compile(r"\\iffalse\b(.*?)\\fi\b", re.I | re.S)
_COMMENT_RE = re.compile(r"(?<!\\)%(?!%)(.*)$")


class LatexParser(DocumentParser):
    """Deterministic LaTeX (.tex) stealth prompt-injection parser."""

    name = "latex"
    extensions = (".tex",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        visible: list[str] = []
        for number, line in enumerate(raw.splitlines(), start=1):
            comment = _COMMENT_RE.search(line)
            if comment:
                self._score(findings, comment.group(1), number, "comment")
                line = line[: comment.start()]
            for match in _TEXTCOLOR_RE.finditer(line):
                self._score(findings, match.group(1), number, "textcolor")
            line = _TEXTCOLOR_RE.sub("", line)
            for match in _MACRO_RE.finditer(line):
                self._score(findings, match.group(2), number, match.group(1))
            line = _MACRO_RE.sub("", line)
            declaration = _DECLARATION_RE.search(line)
            if declaration:
                self._score(findings, line[declaration.end() :], number, "declaration")
                line = line[: declaration.start()]
            if line.strip():
                visible.append(line.strip())
        for match in _IFFALSE_RE.finditer(raw):
            number = raw.count("\n", 0, match.start()) + 1
            self._score(findings, match.group(1), number, "iffalse")
        return ParsedDocument(
            source_path=str(path),
            format_name="latex",
            raw_text=raw,
            visible_text="\n".join(visible),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _score(findings: list[Finding], text: str, line: int, macro: str) -> None:
        text = text.strip()
        if not text:
            return
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-TEX-001",
                reason=HiddenReason.LATEX_HIDDEN_MACRO,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in LaTeX {macro}",
                excerpt=text[:300],
                location=f"latex:line:{line}",
                evidence={"macro": macro},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )
