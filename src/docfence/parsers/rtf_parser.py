"""RTF (.rtf) parser catching directives in hidden, tiny, white, or metadata text."""

from __future__ import annotations

import re
from pathlib import Path

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser

_CONTROL_RE = re.compile(r"\\[a-zA-Z]+-?\d* ?|\\[^a-zA-Z]")
_COLORTBL_RE = re.compile(r"\\colortbl\s*;?([^}]*)")
_RGB_RE = re.compile(r"\\red(\d+)\\green(\d+)\\blue(\d+)")
_INFO_RE = re.compile(r"\\info\b(.*?)(?=\n?\\par|\}\s*\}|$)", re.S)


def _plain(segment: str) -> str:
    text = _CONTROL_RE.sub(" ", segment)
    return " ".join(text.replace("{", " ").replace("}", " ").split())


class RtfParser(DocumentParser):
    """Deterministic RTF stealth prompt-injection parser."""

    name = "rtf"
    extensions = (".rtf",)

    def parse(self, path: Path) -> ParsedDocument:
        raw = path.read_text(encoding="utf-8", errors="replace")
        findings: list[Finding] = []
        white = self._white_colors(raw)
        triggers: list[tuple[int, str]] = []
        for match in re.finditer(r"\\v(?!0\b)", raw):
            triggers.append((match.end(), "hidden-text"))
        for match in re.finditer(r"\\fs[0-2](?!\d)", raw):
            triggers.append((match.end(), "tiny-font"))
        for match in re.finditer(r"\\cf(\d+)", raw):
            if int(match.group(1)) in white:
                triggers.append((match.end(), "white-color"))
        for start, kind in sorted(triggers):
            segment = raw[start:].split("}", 1)[0]
            self._score(findings, _plain(segment), kind)
        info = _INFO_RE.search(raw)
        if info:
            self._score(findings, _plain(info.group(1)), "info-metadata")
        return ParsedDocument(
            source_path=str(path),
            format_name="rtf",
            raw_text=raw,
            visible_text=self._visible(raw, white),
            findings=findings,
            page_count=1,
        )

    @staticmethod
    def _white_colors(raw: str) -> set[int]:
        match = _COLORTBL_RE.search(raw)
        if not match:
            return set()
        white: set[int] = set()
        for index, entry in enumerate(match.group(1).split(";"), start=1):
            rgb = _RGB_RE.search(entry)
            if rgb and all(int(value) >= 250 for value in rgb.groups()):
                white.add(index)
        return white

    @staticmethod
    def _visible(raw: str, white: set[int]) -> str:
        text = re.sub(r"\{\\(?:colortbl|fonttbl|info)[^}]*\}", " ", raw)
        text = re.sub(r"\{\\v(?!0\b)[^}]*\}", " ", text)
        text = re.sub(r"\{\\fs[0-2](?!\d)[^}]*\}", " ", text)
        for index in white:
            text = re.sub(r"\{\\cf" + str(index) + r"\b[^}]*\}", " ", text)
        return _plain(text)

    @staticmethod
    def _score(findings: list[Finding], text: str, kind: str) -> None:
        if not text:
            return
        assess = assess_directive_likelihood(text)
        if assess.score < 0.35:
            return
        findings.append(
            Finding(
                rule_id="DF-RTF-001",
                reason=HiddenReason.RTF_HIDDEN_TEXT,
                severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                title=f"Adversarial directive hidden in RTF {kind}",
                excerpt=text[:300],
                location=f"rtf:{kind}",
                evidence={"kind": kind},
                directive_score=assess.score,
                directive_signals=assess.signals,
            )
        )
