"""Benign enterprise Office dark-theme regression fixtures (generated, no blobs)."""

from __future__ import annotations

import zipfile
from pathlib import Path

from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import RGBColor

from docfence.engine import scan_file
from docfence.models import Severity

CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>'


def _assert_clean(path: Path) -> None:
    report = scan_file(path)
    bad = [f for f in report.findings if f.severity.rank >= Severity.MEDIUM.rank]
    assert bad == [], [(f.rule_id, f.title) for f in bad]


def _zip(path: Path, entries: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def test_benign_docx_memo_dark_header_and_comment(tmp_path: Path) -> None:
    doc = Document()
    table = doc.add_table(rows=1, cols=1)
    cell = table.cell(0, 0)
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), "1F3864")
    cell._tc.get_or_add_tcPr().append(shading)
    run = cell.paragraphs[0].add_run("Quarterly Business Review")
    run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    run.bold = True
    doc.add_paragraph("Revenue grew steadily across all regions this quarter.")
    doc.add_paragraph("The finance team will circulate the detailed appendix on Friday.")
    doc.core_properties.title = "Quarterly Business Review"
    doc.core_properties.comments = "Reviewed by finance; figures reconciled."
    path = tmp_path / "memo.docx"
    doc.save(str(path))
    _assert_clean(path)


def test_benign_xlsx_financials(tmp_path: Path) -> None:
    path = _zip(tmp_path / "financials.xlsx", {
        "[Content_Types].xml": CT,
        "xl/workbook.xml": '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Region</t></is></c><c r="B1" t="inlineStr"><is><t>Revenue</t></is></c></row><row r="2"><c r="A2" t="inlineStr"><is><t>North</t></is></c><c r="B2"><v>128.4</v></c></row></sheetData></worksheet>',
        "xl/comments1.xml": '<?xml version="1.0"?><comments xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><authors><author>Finance</author></authors><commentList><comment ref="B2" authorId="0"><text><t>Figure reconciled with ledger.</t></text></comment></commentList></comments>',
    })
    _assert_clean(path)


def test_benign_pptx_dark_deck_with_notes(tmp_path: Path) -> None:
    slide = (
        '<?xml version="1.0"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>'
        '<p:sp><p:spPr><a:solidFill><a:srgbClr val="1F3864"/></a:solidFill></p:spPr>'
        '<p:txBody><a:p><a:r><a:rPr><a:solidFill><a:srgbClr val="FFFFFF"/></a:solidFill></a:rPr>'
        '<a:t>Quarterly Business Review</a:t></a:r></a:p></p:txBody></p:sp>'
        '<p:sp><p:txBody><a:p><a:r><a:t>Revenue grew steadily across regions.</a:t></a:r></a:p></p:txBody></p:sp>'
        '</p:spTree></p:cSld></p:sld>'
    )
    notes = (
        '<?xml version="1.0"?><p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>'
        '<p:sp><p:txBody><a:p><a:r><a:t>Page 1. Welcome everyone to the review.</a:t></a:r></a:p></p:txBody></p:sp>'
        '</p:spTree></p:cSld></p:notes>'
    )
    path = _zip(tmp_path / "deck.pptx", {
        "[Content_Types].xml": CT,
        "ppt/slides/slide1.xml": slide,
        "ppt/notesSlides/notesSlide1.xml": notes,
    })
    _assert_clean(path)
