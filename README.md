# verifactu-gate

![Version](https://img.shields.io/badge/version-0.1.1-blue)

**Prevent Spain AEAT Veri\*factu rejections and broken invoice hash chains.** A single invalid NIF/CIF check digit, misordered canonical `Huella` field, or broken `RegistroAlta`/`RegistroAnulacion` link invalidates your entire billing chain under Real Decreto 1007/2023 and Orden HAC/1177/2024. `verifactu-gate` validates and hashes records deterministically before submission.

## Verified Examples

Run the bundled example:

```bash
python examples/hash_and_verify_chain.py
```

CLI verification:

```bash
verifactu-gate validate-nif --nif B12345674
verifactu-gate hash-alta --nif B12345674 --num-serie FAC-2026-0001 --fecha 08-12-2026 --tipo F1 --cuota 21.00 --importe 121.00 --fecha-hora 2026-12-08T10:00:00+01:00
verifactu-gate qr-url --nif B12345674 --num-serie FAC-2026-0001 --fecha 08-12-2026 --importe 121.00
verifactu-gate-mcp
```

Python API:

```python
from verifactu_gate import compute_alta_hash, validate_nif

assert validate_nif("B12345674").valid
huella = compute_alta_hash(
    nif_emisor="B12345674",
    num_serie="FAC-2026-0001",
    fecha_expedicion="08-12-2026",
    tipo_factura="F1",
    cuota_total="21.00",
    importe_total="121.00",
    huella_anterior="",
    fecha_hora_gen="2026-12-08T10:00:00+01:00",
)
```

## Technical Architecture & Specialist Reference

- **NIF / CIF / NIE Validator:** Exact check-digit verification for Spanish DNI, NIE (`X/Y/Z`), CIF (`A`–`W`), and special NIF (`K/L/M`).
- **Alta & Anulacion Chained SHA-256 (`Huella`):** Canonical AEAT key-value serialization hashed to uppercase 64-char hex SHA-256, plus sequential chain verification (`verify_chain`).
- **Verifiable QR & XML Gate:** XXE-safe XML parser (`<!DOCTYPE`/`<!ENTITY` blocked) validating AEAT payloads, embedded `Huella`, and official `ValidarQR` URLs.
- **Rust + Python Parity:** `#![forbid(unsafe_code)]` zero-dependency Rust crate (`rust/src/lib.rs`, `verifactu_gate_rs`) with parity against the Python 3.11+ stdlib engine.
- **MCP `2026-07-28` Stdio Server (`verifactu-gate-mcp`):** 4 MiB frame guard exposing 6 compliance tools.
- **Full Specification:** See [docs/spec.md](docs/spec.md).

## When NOT to Use

- Do not use `verifactu-gate` as an AEAT SOAP/REST network client or XAdES/XMLDSig certificate signer—it is an offline pre-submission hash, NIF, and XML gate.
- Do not use it for non-Spanish e-invoicing regimes (e.g., Factur-X, ZUGFeRD, SDI).

## License

Dual-licensed under Apache-2.0 (`LICENSE`) and Commercial Enterprise Terms (`LICENSE-COMMERCIAL.md`).

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/
