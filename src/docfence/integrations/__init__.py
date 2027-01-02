"""Optional LangChain and LlamaIndex safe document loaders.

The heavy frameworks are imported lazily inside ``load()`` so importing
this module never requires them. Policies:

- ``sanitize``: pass ``sanitized_text`` (hidden spans stripped).
- ``warn``: pass sanitized text and attach findings metadata.
- ``reject``: raise :class:`DocFenceRejectedError` when the report's
  ``max_severity`` is at or above ``threshold``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from docfence.engine import scan_file
from docfence.models import ScanReport, Severity

Policy = Literal["sanitize", "warn", "reject"]


class DocFenceRejectedError(ValueError):
    """Raised by the reject policy when a document is too risky to load."""

    def __init__(self, report: ScanReport) -> None:
        self.report = report
        super().__init__(
            f"docfence rejected {report.source_path}: "
            f"max_severity={report.max_severity.value}, "
            f"findings={len(report.findings)}"
        )


def _metadata(report: ScanReport) -> dict[str, Any]:
    return {
        "source": report.source_path,
        "docfence_format": report.format_name,
        "docfence_max_severity": report.max_severity.value,
        "docfence_finding_count": len(report.findings),
        "docfence_findings": [
            {"rule_id": f.rule_id, "severity": f.severity.value, "location": f.location}
            for f in report.findings
        ],
    }


class _SafeLoader:
    def __init__(
        self,
        file_path: str | Path,
        policy: Policy = "sanitize",
        threshold: Severity = Severity.HIGH,
    ) -> None:
        if policy not in ("sanitize", "warn", "reject"):
            raise ValueError(f"unknown policy: {policy!r}")
        self.file_path = Path(file_path)
        self.policy = policy
        self.threshold = threshold

    def _scan(self) -> tuple[str, dict[str, Any]]:
        report = scan_file(self.file_path)
        if self.policy == "reject" and report.max_severity.rank >= self.threshold.rank:
            raise DocFenceRejectedError(report)
        metadata = _metadata(report) if self.policy == "warn" else {"source": report.source_path}
        return report.sanitized_text, metadata


class DocFenceLangChainLoader(_SafeLoader):
    """LangChain loader returning one sanitized Document."""

    def load(self) -> list[Any]:
        from langchain_core.documents import Document

        text, metadata = self._scan()
        return [Document(page_content=text, metadata=metadata)]


class DocFenceLlamaIndexReader(_SafeLoader):
    """LlamaIndex reader returning one sanitized Document."""

    def load_data(self) -> list[Any]:
        from llama_index.core.schema import Document

        text, metadata = self._scan()
        return [Document(text=text, metadata=metadata)]


__all__ = ["DocFenceLangChainLoader", "DocFenceLlamaIndexReader", "DocFenceRejectedError", "Policy"]
