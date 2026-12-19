"""Example: Validate Spanish NIF/CIF, build a chained Veri*factu Alta/Anulacion hash chain, and verify."""  # noqa: E501

from __future__ import annotations

from verifactu_gate import (
    AltaRecord,
    AnulacionRecord,
    build_qr_url,
    compute_alta_hash,
    compute_anulacion_hash,
    validate_nif,
    verify_chain,
)


def main() -> None:
    nif_res = validate_nif("B12345674")
    print(f"nif={nif_res.normalized} kind={nif_res.kind} valid={nif_res.valid}")
    assert nif_res.valid  # noqa: S101

    h1 = compute_alta_hash(
        nif_emisor=nif_res.normalized,
        num_serie="FAC-2026-0001",
        fecha_expedicion="08-12-2026",
        tipo_factura="F1",
        cuota_total="21.00",
        importe_total="121.00",
        huella_anterior="",
        fecha_hora_gen="2026-12-08T10:00:00+01:00",
    )
    rec1 = AltaRecord(
        nif_emisor=nif_res.normalized,
        num_serie="FAC-2026-0001",
        fecha_expedicion="08-12-2026",
        tipo_factura="F1",
        cuota_total="21.00",
        importe_total="121.00",
        fecha_hora_gen="2026-12-08T10:00:00+01:00",
        huella_anterior="",
        huella=h1,
    )

    h2 = compute_anulacion_hash(
        nif_emisor=nif_res.normalized,
        num_serie="FAC-2026-0001",
        fecha_expedicion="08-12-2026",
        huella_anterior=h1,
        fecha_hora_gen="2026-12-08T10:05:00+01:00",
    )
    rec2 = AnulacionRecord(
        nif_emisor=nif_res.normalized,
        num_serie="FAC-2026-0001",
        fecha_expedicion="08-12-2026",
        fecha_hora_gen="2026-12-08T10:05:00+01:00",
        huella_anterior=h1,
        huella=h2,
    )

    chain_res = verify_chain([rec1, rec2])
    print(f"chain_valid={chain_res.valid} record_count={chain_res.record_count}")
    assert chain_res.valid  # noqa: S101

    qr = build_qr_url(
        nif=nif_res.normalized,
        num_serie="FAC-2026-0001",
        fecha_expedicion="08-12-2026",
        importe_total="121.00",
    )
    print(f"qr_url={qr}")


if __name__ == "__main__":
    main()
