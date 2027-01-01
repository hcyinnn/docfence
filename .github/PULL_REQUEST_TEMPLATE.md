## Summary

Thanks for contributing to DocFence! What does this PR add or fix?

Linked issue: Closes #... (or Refs #...)

## Checklist

- [ ] Added/updated tests (including a benign zero-false-positive control if adding a detector/parser)
- [ ] Zero new runtime dependencies, or the new dependency is justified above
- [ ] Registry contract holds: `test_registry_contract.py` passes — no overlapping extensions!
- [ ] Python 3.10 compatible (e.g. `tomllib` has a fallback; no 3.11+-only syntax/APIs)
- [ ] CLI flags in docs are accurate (`docfence scan --json`, not `--format json`)
- [ ] Local checks passed: `uv run pytest` and `uv run ruff check src tests`
- [ ] No confidential or real-world user documents committed
