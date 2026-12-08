# `verifactu-gate` Technical Specification

Version: `0.1.1`  
Standard Scope: Spain AEAT Veri*factu (Real Decreto 1007/2023 & Orden HAC/1177/2024)

## 1. Core Capabilities

- **NIF / CIF / NIE Validator:** Exact check-digit verification for Spanish DNI (`00000000A`–`99999999Z`), NIE (`X/Y/Z`), CIF (`A`–`W`), and special NIF (`K/L/M`).
- **Alta & Anulacion Chained SHA-256 (`Huella`):** Canonical AEAT key-value serialization (`IDEmisorFactura`, `NumSerieFactura`, `FechaExpedicionFactura`, `TipoFactura`, `CuotaTotal`, `ImporteTotal`, `Huella`, `FechaHoraHusoGenRegistro`) hashed to uppercase 64-character hex SHA-256.
- **Chain Integrity Verifier:** Validates sequential `Huella` chaining across `RegistroAlta` and `RegistroAnulacion` records.
- **Verifiable QR & XML Gate:** Rejects `<!DOCTYPE` / `<!ENTITY` XXE payloads, validates AEAT Veri*factu XML fields, verifies embedded `Huella`, and generates the official AEAT `ValidarQR` URL.
- **Rust Core (`rust/Cargo.toml`):** `#![forbid(unsafe_code)]` zero-dependency crate `verifactu_gate_rs` with SHA-256, NIF/CIF/NIE, Alta/Anulacion hash, and QR URL parity.

## 2. CLI Surface

- `verifactu-gate validate-nif --nif <NIF>`
- `verifactu-gate hash-alta --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --tipo <F1..R5> --cuota <DEC> --importe <DEC> --fecha-hora <ISO8601> [--prev-hash <HEX64>]`
- `verifactu-gate hash-anulacion --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --fecha-hora <ISO8601> [--prev-hash <HEX64>]`
- `verifactu-gate qr-url --nif <NIF> --num-serie <ID> --fecha <DD-MM-YYYY> --importe <DEC> [--no-verifactu]`
- `verifactu-gate validate-xml --xml-file <PATH> [--expected-prev-hash <HEX64>] [--no-verifactu]`
- `verifactu-gate verify-chain --chain-file <JSON_PATH> [--initial-prev-hash <HEX64>]`
- `verifactu-gate check-license [--token <TOKEN>]`

## 3. MCP Stdio Server (`verifactu-gate-mcp`)

- Protocol: MCP `2026-07-28` JSON-RPC 2.0 over stdio with a `4 MiB` frame guard.
- Tools: `validate_nif`, `compute_alta_hash`, `compute_anulacion_hash`, `build_qr_url`, `validate_xml_gate`, `verify_record_chain`.
