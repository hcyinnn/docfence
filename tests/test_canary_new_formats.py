"""Canary round-trips for xlsx/pptx/ics/zip."""

from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from docfence.canary import SUPPORTED_CANARY_VECTORS, embed_canary, verify_canary

CT = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>'


def _zip(path: Path, entries: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return path


def _xlsx(path: Path) -> Path:
    return _zip(path, {
        "[Content_Types].xml": CT,
        "xl/workbook.xml": '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
        "xl/_rels/workbook.xml.rels": '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/worksheets/sheet1.xml": '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Quarterly report</t></is></c></row></sheetData></worksheet>',
    })


def _pptx(path: Path) -> Path:
    return _zip(path, {
        "[Content_Types].xml": CT,
        "ppt/presentation.xml": '<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldSz cx="9144000" cy="6858000"/></p:presentation>',
        "ppt/slides/slide1.xml": '<?xml version="1.0"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>Quarterly report</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>',
    })


@pytest.mark.parametrize("fmt,builder,vectors", [
    ("xlsx", _xlsx, "all"),
    ("pptx", _pptx, "all"),
])
def test_canary_office_round_trip(tmp_path: Path, fmt: str, builder, vectors: str) -> None:
    src = builder(tmp_path / f"clean.{fmt}")
    result = embed_canary(src, vector=vectors, canary_id=f"DOCFENCE-CANARY-{fmt.upper()}-TEST")
    assert verify_canary(result.output_path, result.canary_id).passed


def test_canary_ics_and_zip_round_trip(tmp_path: Path) -> None:
    ics = tmp_path / "event.ics"
    ics.write_text("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Team meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", encoding="utf-8")
    result = embed_canary(ics, vector="all", canary_id="DOCFENCE-CANARY-ICS-TEST")
    assert verify_canary(result.output_path, result.canary_id).passed
    archive = _zip(tmp_path / "docs.zip", {"readme.txt": "Benign visible document."})
    result = embed_canary(archive, canary_id="DOCFENCE-CANARY-ZIP-TEST")
    assert verify_canary(result.output_path, result.canary_id).passed


def test_new_formats_registered() -> None:
    for fmt in ("xlsx", "pptx", "ics", "zip"):
        assert SUPPORTED_CANARY_VECTORS[fmt]
