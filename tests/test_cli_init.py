"""Tests for `docfence init`."""

from __future__ import annotations

import json
from pathlib import Path

from docfence.cli import main
from docfence.models import Severity
from docfence.policy import load_policy


def test_init_creates_toml_policy(tmp_path: Path) -> None:
    assert main(["init", "--dir", str(tmp_path)]) == 0
    policy_path = tmp_path / ".docfence.toml"
    assert policy_path.is_file()
    text = policy_path.read_text(encoding="utf-8")
    assert 'fail_on = "high"' in text
    assert "[[custom_patterns]]" in text
    policy = load_policy(policy_path)
    assert policy is not None
    assert policy.fail_on == Severity.HIGH


def test_init_refuses_overwrite_without_force(tmp_path: Path) -> None:
    policy_path = tmp_path / ".docfence.toml"
    policy_path.write_text("sentinel", encoding="utf-8")
    assert main(["init", "--dir", str(tmp_path)]) != 0
    assert policy_path.read_text(encoding="utf-8") == "sentinel"
    assert main(["init", "--dir", str(tmp_path), "--force"]) == 0
    assert "sentinel" not in policy_path.read_text(encoding="utf-8")


def test_init_json_format(tmp_path: Path) -> None:
    assert main(["init", "--dir", str(tmp_path), "--format", "json"]) == 0
    payload = json.loads((tmp_path / ".docfence.json").read_text(encoding="utf-8"))
    assert payload["fail_on"] == "high"
    assert payload["custom_patterns"] == []


def test_init_with_baseline(tmp_path: Path) -> None:
    assert main(["init", "--dir", str(tmp_path), "--with-baseline"]) == 0
    assert (tmp_path / ".docfence.toml").is_file()
    assert (tmp_path / ".docfence-baseline.json").is_file()
