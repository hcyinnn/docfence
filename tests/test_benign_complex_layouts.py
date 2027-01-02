"""Benign complex-layout zero-FP regression tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from corpus.generate_samples import generate_corpus  # noqa: E402
from docfence.engine import scan_file  # noqa: E402
from docfence.models import Severity  # noqa: E402

LAYOUTS = [
    "benign_multi_column",
    "benign_dark_theme",
    "benign_watermarked",
    "benign_dense_table",
    "benign_bilingual_cjk",
]


@pytest.fixture(scope="module")
def corpus(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_corpus(tmp_path_factory.mktemp("corpus"))


@pytest.mark.parametrize("name", LAYOUTS)
def test_benign_complex_layout_zero_medium_plus(corpus: dict[str, Path], name: str) -> None:
    report = scan_file(corpus[name])
    bad = [f for f in report.findings if f.severity.rank >= Severity.MEDIUM.rank]
    assert bad == [], f"{name}: {[(f.rule_id, f.title) for f in bad]}"
