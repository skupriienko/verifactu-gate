# Commercial License & Community Grant (`LICENSE-COMMERCIAL.md`)

**Copyright (c) 2026 Serhii Kupriienko (`verifactu-xml-hash-gate`). All rights reserved.**

This repository operates under an **Open-Core Dual-Contour Model** combining an open-source core (**`Apache-2.0`**, [`LICENSE`](LICENSE)) with a commercial **Common Paper Software License Agreement (Version 1.0)** Cover Page for high-volume enterprise and managed SaaS deployments.

## 1. Permanently Open-Source Core (`Apache-2.0`)

The following components remain permanently free and open-source under the **Apache License, Version 2.0**:
- Local CLI (`verifactu-xml-hash-gate`) for NIF/CIF validation, Alta/Anulacion SHA-256 hash computation, chain verification, QR URL generation, and XML gating.
- Pure-Python stdlib engine (`verifactu_xml_hash_gate.engine`) and zero-dependency Rust crate (`rust/src/lib.rs`).
- Local MCP stdio server (`verifactu-xml-hash-gate-mcp`) for developer and single-workspace agent workflows.

## 2. Commercial Enterprise Tier (`$199.00/mo` per Workspace)

A commercial license (`VERIFACTU_GATE_LICENSE` token with `VERIFACTU_GATE_ENFORCE_LICENSE=1`) is required for:
1. Organizations with **200+ employees** or **`>= $10M USD`** annual gross revenue running production AEAT Veri*factu submission pipelines.
2. Multi-tenant hosted SaaS or managed compliance gateways embedding `verifactu-xml-hash-gate` for third-party taxpayers.

## 3. Community Seed Grant (`$0/mo`, `< 200` Employees)

Organizations with fewer than 200 employees and less than $10M USD annual gross revenue may self-host for internal invoicing compliance at no cost (`VERIFACTU_GATE_ENFORCE_LICENSE=0`).
