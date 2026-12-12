# Changelog

## [0.1.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [0.1.1] - 2026-12-08

- Renamed repository and distribution package from `verifactu-xml-hash-gate` (`verifactu_xml_hash_gate`) to `verifactu-gate` (`verifactu_gate`).
- Updated CLI entrypoints to `verifactu-gate` and `verifactu-gate-mcp`, and Rust crate to `verifactu_gate_rs`.
- Added `examples/hash_and_verify_chain.py` and `docs/spec.md`.
- Updated `pyproject.toml` with `[project.urls]` and `[tool.mutmut]`.
