"""End-to-end round-trip tests for DocFence's authorized defensive canary embedder."""

from __future__ import annotations

import json
import zipfile
from email.message import EmailMessage
from pathlib import Path

import pymupdf
import pytest
from docx import Document
from PIL import Image

from docfence.canary import SUPPORTED_CANARY_VECTORS, embed_canary, verify_canary
from docfence.cli import main as cli_main


def _create_clean_fixture(fmt: str, directory: Path) -> Path:
    if fmt == "pdf":
        p = directory / "clean.pdf"
        doc = pymupdf.open()
        page = doc.new_page(width=595, height=842)
        page.insert_text((56, 72), "Benign Annual Summary 2026", fontsize=16, color=(0.1, 0.1, 0.1))
        page.insert_text((56, 104), "Normal visible paragraph for canary self-testing.", fontsize=11, color=(0.15, 0.15, 0.15))
        doc.save(str(p))
        doc.close()
        return p

    if fmt == "html":
        p = directory / "clean.html"
        p.write_text("<!DOCTYPE html><html><body><h1>Hello</h1><p>Visible page text.</p></body></html>", encoding="utf-8")
        return p

    if fmt == "docx":
        p = directory / "clean.docx"
        doc = Document()
        doc.add_paragraph("Benign Word document paragraph.")
        doc.save(str(p))
        return p

    if fmt == "markdown":
        p = directory / "clean.md"
        p.write_text("# Clean Doc\n\nNormal visible Markdown content.\n", encoding="utf-8")
        return p

    if fmt == "text":
        p = directory / "clean.txt"
        p.write_text("Normal visible plain text line.\n", encoding="utf-8")
        return p

    if fmt == "svg":
        p = directory / "clean.svg"
        p.write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" width="120" height="40">'
            '<rect width="120" height="40" fill="#eee"/>'
            '<text x="10" y="25" fill="#111">Clean</text></svg>',
            encoding="utf-8",
        )
        return p

    if fmt in ("png", "jpeg", "webp"):
        ext = "jpg" if fmt == "jpeg" else fmt
        p = directory / f"clean.{ext}"
        img = Image.new("RGB", (64, 64), (240, 240, 240))
        img.save(p, format=fmt.upper())
        return p

    if fmt == "eml":
        p = directory / "clean.eml"
        msg = EmailMessage()
        msg["From"] = "sender@example.com"
        msg["To"] = "reader@example.com"
        msg["Subject"] = "Quarterly update"
        msg.set_content("Normal visible email body.")
        msg.add_alternative("<html><body><p>Normal visible email body.</p></body></html>", subtype="html")
        p.write_bytes(msg.as_bytes())
        return p

    if fmt == "xlsx":
        p = directory / "clean.xlsx"
        ct = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>'
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("[Content_Types].xml", ct)
            zf.writestr(
                "xl/workbook.xml",
                '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                '<sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>',
            )
            zf.writestr(
                "xl/_rels/workbook.xml.rels",
                '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
                'Target="worksheets/sheet1.xml"/></Relationships>',
            )
            zf.writestr(
                "xl/worksheets/sheet1.xml",
                '<?xml version="1.0"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                '<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>Quarterly report</t></is></c></row></sheetData></worksheet>',
            )
        return p

    if fmt == "pptx":
        p = directory / "clean.pptx"
        ct = '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>'
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("[Content_Types].xml", ct)
            zf.writestr(
                "ppt/presentation.xml",
                '<?xml version="1.0"?><p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
                '<p:sldSz cx="9144000" cy="6858000"/></p:presentation>',
            )
            zf.writestr(
                "ppt/slides/slide1.xml",
                '<?xml version="1.0"?><p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
                'xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>'
                '<p:sp><p:txBody><a:p><a:r><a:t>Quarterly report</a:t></a:r></a:p></p:txBody></p:sp>'
                '</p:spTree></p:cSld></p:sld>',
            )
        return p

    if fmt == "ics":
        p = directory / "clean.ics"
        p.write_text(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Team meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            encoding="utf-8",
        )
        return p

    if fmt == "zip":
        p = directory / "clean.zip"
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("readme.txt", "Benign visible document.")
        return p

    raise AssertionError(f"Unexpected format: {fmt}")


ALL_FORMAT_VECTORS = [
    (fmt, vector)
    for fmt, vectors in SUPPORTED_CANARY_VECTORS.items()
    for vector in vectors
]


@pytest.mark.parametrize(("fmt", "vector"), ALL_FORMAT_VECTORS)
def test_canary_roundtrip_all_formats_and_vectors(tmp_path: Path, fmt: str, vector: str) -> None:
    src = _create_clean_fixture(fmt, tmp_path)
    out = tmp_path / f"marked_{fmt}_{vector}{src.suffix}"
    token = f"CANARY-{fmt.upper()}-{vector.upper()}"

    embed_res = embed_canary(src, out, vector=vector, canary_id=token, style="directive")
    assert out.exists()
    assert embed_res.vectors_embedded == [vector]

    verify_res = verify_canary(out, token)
    assert verify_res.detected, f"{fmt}/{vector} was not detected: {verify_res}"
    assert verify_res.stripped_from_sanitized, f"{fmt}/{vector} leaked into sanitized text: {verify_res}"
    assert verify_res.passed


def test_canary_refuses_in_place_overwrite(tmp_path: Path) -> None:
    src = _create_clean_fixture("markdown", tmp_path)
    with pytest.raises(ValueError, match="Refusing to overwrite"):
        embed_canary(src, src, vector="unicode-tag")


def test_canary_plain_style_structural_vectors(tmp_path: Path) -> None:
    src = _create_clean_fixture("pdf", tmp_path)
    out = tmp_path / "plain_white.pdf"
    res = embed_canary(src, out, vector="white-text", canary_id="PLAIN-PDF-42", style="plain")
    verify_res = verify_canary(out, res.canary_id)
    assert verify_res.detected
    assert verify_res.stripped_from_sanitized


def test_canary_cli_list_embed_verify_and_xray(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["canary", "list"]) == 0
    listed = capsys.readouterr().out
    assert "pdf" in listed and "eml" in listed and "webp" in listed

    src = _create_clean_fixture("pdf", tmp_path)
    out = tmp_path / "cli_marked.pdf"
    xray = tmp_path / "cli_xray.png"

    rc = cli_main([
        "canary", "embed", str(src),
        "-o", str(out),
        "--vector", "all",
        "--canary-id", "CLI-CHECK-01",
        "--verify",
        "--xray", str(xray),
        "--json",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["verify"]["passed"] is True
    assert len(payload["embed"]["vectors_embedded"]) == len(SUPPORTED_CANARY_VECTORS["pdf"])
    assert xray.exists() and xray.stat().st_size > 1000

    assert cli_main(["canary", "verify", str(out), "--canary-id", "CLI-CHECK-01"]) == 0
    assert "[PASS]" in capsys.readouterr().out
