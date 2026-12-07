---
name: verifactu-xml-hash-gate
description: Validate Spain AEAT Veri*factu NIF/CIF, chained SHA-256 Alta/Anulacion record hashes, QR URLs, and XML payloads.
---

# verifactu-xml-hash-gate

Zero-dependency Python 3.11+ & `#![forbid(unsafe_code)]` Rust gate for Spain AEAT Veri*factu (Orden HAC/1177/2024).

## CLI Commands

- `verifactu-xml-hash-gate validate-nif --nif <NIF>`
- `verifactu-xml-hash-gate hash-alta --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --tipo <F1..R5> --cuota <DEC> --importe <DEC> --fecha-hora <ISO8601> [--prev-hash <HEX64>]`
- `verifactu-xml-hash-gate hash-anulacion --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --fecha-hora <ISO8601> [--prev-hash <HEX64>]`
- `verifactu-xml-hash-gate qr-url --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --importe <DEC> [--no-verifactu]`
- `verifactu-xml-hash-gate validate-xml --xml-file <PATH> [--expected-prev-hash <HEX64>]`
- `verifactu-xml-hash-gate verify-chain --chain-file <JSON_PATH>`

## MCP Server (`verifactu-xml-hash-gate-mcp`)

Protocol: MCP `2026-07-28` stdio JSON-RPC 2.0 (4 MiB frame guard).
Tools: `validate_nif`, `compute_alta_hash`, `compute_anulacion_hash`, `build_qr_url`, `validate_xml_gate`, `verify_record_chain`.
