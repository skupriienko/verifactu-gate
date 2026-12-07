"""Mutation-killing tests for Veri*factu hash, chain, and NIF/CIF guards."""

from __future__ import annotations

from verifactu_xml_hash_gate import (
    AltaRecord,
    compute_alta_hash,
    validate_nif,
    validate_verifactu_xml,
    verify_chain,
)


def test_mutation_detects_single_char_tamper_in_chain() -> None:
    h1 = compute_alta_hash(
        "B12345674", "F-1", "07-12-2026", "F1", "21.00", "121.00", "", "2026-12-07T10:00:00+01:00"
    )
    # Tamper ImporteTotal from 121.00 to 121.01 while keeping original h1
    res = verify_chain(
        [
            AltaRecord(
                "B12345674",
                "F-1",
                "07-12-2026",
                "F1",
                "21.00",
                "121.01",
                "2026-12-07T10:00:00+01:00",
                "",
                h1,
            )
        ]
    )
    assert res.valid is False
    assert any(issue.code == "HASH_MISMATCH" for issue in res.issues)


def test_mutation_detects_chain_break_in_second_record() -> None:
    h1 = compute_alta_hash(
        "B12345674", "F-1", "07-12-2026", "F1", "21.00", "121.00", "", "2026-12-07T10:00:00+01:00"
    )
    wrong_prev = "0" * 64
    h2 = compute_alta_hash(
        "B12345674",
        "F-2",
        "07-12-2026",
        "F1",
        "21.00",
        "121.00",
        wrong_prev,
        "2026-12-07T10:05:00+01:00",
    )
    res = verify_chain(
        [
            AltaRecord(
                "B12345674",
                "F-1",
                "07-12-2026",
                "F1",
                "21.00",
                "121.00",
                "2026-12-07T10:00:00+01:00",
                "",
                h1,
            ),
            AltaRecord(
                "B12345674",
                "F-2",
                "07-12-2026",
                "F1",
                "21.00",
                "121.00",
                "2026-12-07T10:05:00+01:00",
                wrong_prev,
                h2,
            ),
        ]
    )
    assert res.valid is False
    assert any(issue.code == "CHAIN_BREAK" and issue.index == 1 for issue in res.issues)


def test_mutation_rejects_missing_timezone_and_bad_tipo() -> None:
    res = verify_chain(
        [
            AltaRecord(
                "B12345674",
                "F-1",
                "07-12-2026",
                "X9",
                "21.00",
                "121.00",
                "2026-12-07T10:00:00",
                "",
                "",
            )
        ]
    )
    codes = {issue.code for issue in res.issues}
    assert "INVALID_TIMESTAMP" in codes
    assert "INVALID_TIPO_FACTURA" in codes


def test_mutation_xml_expected_prev_hash_mismatch() -> None:
    h1 = compute_alta_hash(
        "B12345674", "F-1", "07-12-2026", "F1", "21.00", "121.00", "", "2026-12-07T10:00:00+01:00"
    )
    xml_doc = f"""<RegistroAlta>
      <IDEmisorFactura>B12345674</IDEmisorFactura>
      <NumSerieFactura>F-1</NumSerieFactura>
      <FechaExpedicionFactura>07-12-2026</FechaExpedicionFactura>
      <TipoFactura>F1</TipoFactura>
      <CuotaTotal>21.00</CuotaTotal>
      <ImporteTotal>121.00</ImporteTotal>
      <FechaHoraHusoGenRegistro>2026-12-07T10:00:00+01:00</FechaHoraHusoGenRegistro>
      <Huella>{h1}</Huella>
    </RegistroAlta>"""
    res = validate_verifactu_xml(xml_doc, expected_prev_hash="A" * 64)
    assert res.valid is False
    assert any("CHAIN_BREAK" in err for err in res.errors)


def test_mutation_cif_letter_only_vs_digit_only() -> None:
    # A = digit-only, Q = letter-only
    assert validate_nif("A12345674").valid is True
    assert validate_nif("A1234567D").valid is False
    assert validate_nif("Q2826000H").valid is True
    assert validate_nif("Q28260008").valid is False
