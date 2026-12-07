"""Property-based invariant tests for Veri*factu hashing and chaining."""

from __future__ import annotations

import random

from verifactu_xml_hash_gate import (
    AltaRecord,
    build_qr_url,
    compute_alta_hash,
    validate_nif,
    verify_chain,
)


def test_property_alta_hash_determinism_and_hex_invariant() -> None:
    rng = random.Random(20261207)
    for idx in range(25):
        serie = f"SER-{idx}-{rng.randint(1000, 9999)}"
        cuota = f"{rng.randint(1, 500)}.00"
        importe = f"{rng.randint(501, 2000)}.00"
        h_a = compute_alta_hash(
            "B12345674", serie, "07-12-2026", "F1", cuota, importe, "", "2026-12-07T12:00:00+01:00"
        )
        h_b = compute_alta_hash(
            "B12345674", serie, "07-12-2026", "F1", cuota, importe, "", "2026-12-07T12:00:00+01:00"
        )
        assert h_a == h_b
        assert len(h_a) == 64
        assert all(c in "0123456789ABCDEF" for c in h_a)


def test_property_chain_scales_linearly_with_valid_links() -> None:
    prev = ""
    records: list[AltaRecord] = []
    for idx in range(10):
        serie = f"INV-2026-{idx:04d}"
        h = compute_alta_hash(
            "B12345674",
            serie,
            "07-12-2026",
            "F1",
            "21.00",
            "121.00",
            prev,
            "2026-12-07T12:00:00+01:00",
        )
        records.append(
            AltaRecord(
                nif_emisor="B12345674",
                num_serie=serie,
                fecha_expedicion="07-12-2026",
                tipo_factura="F1",
                cuota_total="21.00",
                importe_total="121.00",
                fecha_hora_gen="2026-12-07T12:00:00+01:00",
                huella_anterior=prev,
                huella=h,
            )
        )
        prev = h

    res = verify_chain(records)
    assert res.valid is True
    assert res.record_count == 10
    assert len(set(res.computed_hashes)) == 10


def test_property_dni_check_letter_bijection_sample() -> None:
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    for num in (0, 1, 23, 12345678, 87654321, 99999999):
        expected = letters[num % 23]
        dni = f"{num:08d}{expected}"
        assert validate_nif(dni).valid is True
        wrong = letters[(num + 1) % 23]
        assert validate_nif(f"{num:08d}{wrong}").valid is False


def test_property_qr_url_encodes_reserved_chars() -> None:
    url = build_qr_url("B12345674", "A/B C&D=1", "07-12-2026", "121.00")
    assert "numserie=A%2FB%20C%26D%3D1" in url
    assert url.startswith("https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR?")
