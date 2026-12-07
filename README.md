# verifactu-xml-hash-gate

Deterministic **Spain AEAT Veri*factu** compliance gate (Real Decreto 1007/2023 & Orden HAC/1177/2024):
- **NIF / CIF / NIE Validator**: Exact check-digit verification for Spanish DNI, NIE (`X/Y/Z`), CIF (`A-W`), and special NIF (`K/L/M`).
- **Alta & Anulacion Chained SHA-256 Hash (`Huella`)**: Canonical AEAT key-value serialization (`IDEmisorFactura`, `NumSerieFactura`, `FechaExpedicionFactura`, `TipoFactura`, `CuotaTotal`, `ImporteTotal`, `Huella`, `FechaHoraHusoGenRegistro`) hashed to uppercase 64-char hex SHA-256.
- **Chain Integrity Verifier**: Validates sequential `Huella` chaining across `RegistroAlta` and `RegistroAnulacion` records.
- **Verifiable QR & XML Gate**: Safe XML parser (rejects `DOCTYPE`/`ENTITY`) that validates AEAT Veri*factu XML payloads, verifies the embedded `Huella`, and generates the official AEAT `ValidarQR` URL.
- **Rust + Python Fallback Parity**: `#![forbid(unsafe_code)]` zero-dependency Rust crate (`rust/src/lib.rs`) with 100% parity against the zero-dependency Python 3.11+ stdlib engine.
- **MCP 2026-07-28 Stdio Server**: `verifactu-xml-hash-gate-mcp` exposing 5 JSON-RPC 2.0 tools with a 4 MiB frame guard.

## Quick Start

```bash
# Run CLI
PYTHONPATH=src python -m verifactu_xml_hash_gate.cli validate-nif --nif B12345674
PYTHONPATH=src python -m verifactu_xml_hash_gate.cli hash-alta \
  --nif B12345674 --num-serie FAC-2026-0001 --fecha 07-12-2026 \
  --tipo F1 --cuota 21.00 --importe 121.00 \
  --fecha-hora 2026-12-07T14:30:00+01:00

# Run tests
PYTHONPATH=src pytest -W error
cargo test --manifest-path rust/Cargo.toml
```
