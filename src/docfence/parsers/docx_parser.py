"""DOCX parser catching w:vanish hidden runs, white/microscopic fonts, and metadata injections."""

from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.oxml.ns import qn

from docfence.detectors.payload_heuristics import assess_directive_likelihood
from docfence.models import Finding, HiddenReason, ParsedDocument, Severity
from docfence.parsers.base import DocumentParser
from docfence.parsers.image_svg_parser import scan_embedded_media


def _is_run_vanished(run) -> bool:
    rpr = run._r.find(qn("w:rPr"))
    if rpr is None:
        return False
    for tag_name in ("w:vanish", "w:webHidden"):
        el = rpr.find(qn(tag_name))
        if el is not None:
            val = el.get(qn("w:val"))
            if val is None or val.lower() not in ("0", "false"):
                return True
    return False


def _run_is_white(run) -> bool:
    color = run.font.color
    if color is not None and color.rgb is not None:
        hex_str = str(color.rgb).upper()
        if len(hex_str) == 6:
            r, g, b = int(hex_str[0:2], 16), int(hex_str[2:4], 16), int(hex_str[4:6], 16)
            return r >= 242 and g >= 242 and b >= 242
    return False


def _has_dark_shading(props_el) -> bool:
    """Return True when w:shd sets a dark solid fill (making white text legible)."""
    if props_el is None:
        return False
    shd = props_el.find(qn("w:shd"))
    if shd is None:
        return False
    fill = (shd.get(qn("w:fill")) or "").strip().lstrip("#").upper()
    if len(fill) != 6 or fill in ("AUTO", "FFFFFF"):
        return False
    try:
        r, g, b = int(fill[0:2], 16), int(fill[2:4], 16), int(fill[4:6], 16)
    except ValueError:
        return False
    luminance = 0.2126 * r + 0.7152 * g + 0.0722 * b
    return luminance < 128.0


def _run_font_pt(run) -> float | None:
    if run.font.size is not None:
        return float(run.font.size.pt)
    return None


class DocxParser(DocumentParser):
    """Deterministic Word (.docx) stealth content parser."""

    name = "docx"
    extensions = (".docx",)

    def parse(self, path: Path) -> ParsedDocument:
        doc = Document(str(path))
        findings: list[Finding] = []
        raw_parts: list[str] = []
        visible_parts: list[str] = []

        def inspect_paragraph(para, loc_prefix: str, *, cell_dark: bool = False) -> None:
            para_dark = cell_dark or _has_dark_shading(para._p.find(qn("w:pPr")))
            vis_runs: list[str] = []
            for run_idx, run in enumerate(para.runs):
                txt = run.text
                if not txt:
                    continue
                raw_parts.append(txt)
                if not txt.strip():
                    vis_runs.append(txt)
                    continue

                vanished = _is_run_vanished(run)
                run_dark = para_dark or _has_dark_shading(run._r.find(qn("w:rPr")))
                white = _run_is_white(run) and not run_dark
                pt = _run_font_pt(run)
                tiny = pt is not None and pt < 2.0

                if vanished or white or tiny:
                    assess = assess_directive_likelihood(txt)
                    reason = (
                        HiddenReason.DOCX_VANISH_OR_HIDDEN
                        if vanished
                        else HiddenReason.DOCX_TINY_OR_WHITE_FONT
                    )
                    sev = Severity.CRITICAL if assess.score >= 0.35 else Severity.HIGH
                    findings.append(
                        Finding(
                            rule_id="DF-DOCX-001" if vanished else "DF-DOCX-002",
                            reason=reason,
                            severity=sev,
                            title=(
                                "Hidden Word run (w:vanish / w:webHidden)"
                                if vanished
                                else "White or microscopic font in Word run"
                            ),
                            excerpt=txt[:300],
                            location=f"{loc_prefix}:run:{run_idx}",
                            evidence={
                                "vanish": vanished,
                                "white_font": white,
                                "font_pt": pt,
                            },
                            directive_score=assess.score,
                            directive_signals=assess.signals,
                        )
                    )
                else:
                    vis_runs.append(txt)

            if vis_runs:
                visible_parts.append("".join(vis_runs))

        for idx, para in enumerate(doc.paragraphs):
            inspect_paragraph(para, f"paragraph:{idx + 1}")

        for t_idx, table in enumerate(doc.tables):
            for r_idx, row in enumerate(table.rows):
                for c_idx, cell in enumerate(row.cells):
                    cell_dark = _has_dark_shading(cell._tc.find(qn("w:tcPr")))
                    for p_idx, para in enumerate(cell.paragraphs):
                        inspect_paragraph(para, f"table:{t_idx + 1}:r{r_idx + 1}c{c_idx + 1}:p{p_idx + 1}", cell_dark=cell_dark)

        # Core properties metadata
        props = doc.core_properties
        for prop_name in ("author", "comments", "keywords", "subject", "title"):
            val = str(getattr(props, prop_name, "") or "").strip()
            if not val:
                continue
            assess = assess_directive_likelihood(val)
            if assess.score >= 0.35:
                findings.append(
                    Finding(
                        rule_id="DF-DOCX-003",
                        reason=HiddenReason.DOCX_COMMENT_OR_METADATA,
                        severity=Severity.CRITICAL if assess.score >= 0.45 else Severity.HIGH,
                        title=f"Adversarial directive hidden in DOCX property '{prop_name}'",
                        excerpt=val[:300],
                        location=f"metadata:{prop_name}",
                        evidence={"property": prop_name},
                        directive_score=assess.score,
                        directive_signals=assess.signals,
                    )
                )

        findings.extend(scan_embedded_media(path, "word/media/", "docx"))
        return ParsedDocument(
            source_path=str(path),
            format_name="docx",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible_parts),
            findings=findings,
            page_count=1,
        )
