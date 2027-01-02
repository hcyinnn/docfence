"""Unix mailbox (.mbox) parser reusing the EML parser per message."""

from __future__ import annotations

import mailbox
import tempfile
from dataclasses import replace
from pathlib import Path

from docfence.models import Finding, ParsedDocument
from docfence.parsers.base import DocumentParser
from docfence.parsers.eml_parser import EmlParser

MAX_MESSAGES = 1000
MAX_MESSAGE_BYTES = 5_000_000


class MboxParser(DocumentParser):
    """Deterministic .mbox multi-message stealth prompt-injection parser."""

    name = "mbox"
    extensions = (".mbox",)

    def parse(self, path: Path) -> ParsedDocument:
        findings: list[Finding] = []
        raw_parts: list[str] = []
        visible_parts: list[str] = []
        eml = EmlParser()
        box = mailbox.mbox(str(path), create=False)
        try:
            for index, message in enumerate(box):
                if index >= MAX_MESSAGES:
                    break
                payload = message.as_bytes()
                if len(payload) > MAX_MESSAGE_BYTES:
                    continue
                tmp_path: Path | None = None
                try:
                    with tempfile.NamedTemporaryFile(delete=False, suffix=".eml") as handle:
                        handle.write(payload)
                        tmp_path = Path(handle.name)
                    parsed = eml.parse(tmp_path)
                finally:
                    if tmp_path is not None:
                        tmp_path.unlink(missing_ok=True)
                raw_parts.append(parsed.raw_text)
                if parsed.visible_text:
                    visible_parts.append(parsed.visible_text)
                for finding in parsed.findings:
                    findings.append(
                        replace(finding, location=f"mbox:msg[{index}]:{finding.location}")
                    )
        finally:
            box.close()
        return ParsedDocument(
            source_path=str(path),
            format_name="mbox",
            raw_text="\n".join(raw_parts),
            visible_text="\n".join(visible_parts),
            findings=findings,
            page_count=1,
        )
