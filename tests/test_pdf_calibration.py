"""PDF calibration: off-page dedupe and math-overlay downgrade."""

from __future__ import annotations

from pathlib import Path

import pymupdf

from docfence.engine import scan_file
from docfence.models import Severity


def _make_pdf(path: Path) -> Path:
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((56, 90), "Figure 1: training curves", fontsize=14, color=(0.1, 0.1, 0.1))
    for i in range(5):
        page.insert_text((700, 120 + i * 20), "Original FedAvg", fontsize=10, color=(0.1, 0.1, 0.1))
    try:
        page.insert_text((56, 200), "X / X_ctrl", fontsize=12, color=(0.1, 0.1, 0.1), opacity=0.03)
    except TypeError:
        page.insert_text((56, 200), "X / X_ctrl", fontsize=12, color=(0.97, 0.97, 0.97))
    doc.save(str(path))
    doc.close()
    return path


def test_repeated_off_page_labels_deduplicated(tmp_path: Path) -> None:
    report = scan_file(_make_pdf(tmp_path / "paper.pdf"))
    off_page = [f for f in report.findings if f.rule_id == "DF-PDF-005"]
    assert len(off_page) == 1, [(f.rule_id, f.excerpt, f.location) for f in report.findings]
    assert int(off_page[0].evidence.get("repeat_count", 1)) >= 5


def test_math_only_low_opacity_not_medium_plus(tmp_path: Path) -> None:
    report = scan_file(_make_pdf(tmp_path / "paper.pdf"))
    math_hits = [f for f in report.findings if "X_ctrl" in f.excerpt]
    assert all(f.severity.rank < Severity.MEDIUM.rank for f in math_hits)
