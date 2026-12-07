"""Unit tests for Spain AEAT Veri*factu engine and license guard."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from verifactu_xml_hash_gate import (
    AltaRecord,
    AnulacionRecord,
    build_qr_url,
    canonical_alta_payload,
    canonical_anulacion_payload,
    check_license,
    compute_alta_hash,
    compute_anulacion_hash,
    validate_nif,
    validate_verifactu_xml,
    verify_chain,
)


def test_validate_nif_dni_nie_cif() -> None:
    dni = validate_nif("12345678z")
    assert dni.valid is True
    assert dni.kind == "DNI"
    assert dni.normalized == "12345678Z"

    nie = validate_nif("X-1234567-L")
    assert nie.valid is True
    assert nie.kind == "NIE"
    assert nie.normalized == "X1234567L"

    cif = validate_nif("B12345674")
    assert cif.valid is True
    assert cif.kind == "CIF"

    bad = validate_nif("B12345679")
    assert bad.valid is False
    assert bad.kind == "INVALID"


def test_alta_and_anulacion_hash_format() -> None:
    payload = canonical_alta_payload(
        nif_emisor="B12345674",
        num_serie="FAC-2026-0001",
        fecha_expedicion="07-12-2026",
        tipo_factura="F1",
        cuota_total="21.00",
        importe_total="121.00",
        huella_anterior="",
        fecha_hora_gen="2026-12-07T14:30:00+01:00",
    )
    assert payload == (
        "IDEmisorFactura=B12345674&NumSerieFactura=FAC-2026-0001"
        "&FechaExpedicionFactura=07-12-2026&TipoFactura=F1"
        "&CuotaTotal=21.00&ImporteTotal=121.00&Huella="
        "&FechaHoraHusoGenRegistro=2026-12-07T14:30:00+01:00"
    )
    h1 = compute_alta_hash(
        "B12345674",
        "FAC-2026-0001",
        "07-12-2026",
        "F1",
        "21.00",
        "121.00",
        "",
        "2026-12-07T14:30:00+01:00",
    )
    assert len(h1) == 64
    assert h1 == h1.upper()

    anul_payload = canonical_anulacion_payload(
        "B12345674",
        "FAC-2026-0001",
        "07-12-2026",
        h1,
        "2026-12-07T15:00:00+01:00",
    )
    assert f"&Huella={h1}&" in anul_payload
    h2 = compute_anulacion_hash(
        "B12345674",
        "FAC-2026-0001",
        "07-12-2026",
        h1,
        "2026-12-07T15:00:00+01:00",
    )
    assert len(h2) == 64
    assert h2 != h1


def test_build_qr_url_variants() -> None:
    vf = build_qr_url("B12345674", "FAC/2026/1", "07-12-2026", "121.00", verifactu=True)
    assert vf == (
        "https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/ValidarQR"
        "?nif=B12345674&numserie=FAC%2F2026%2F1&fecha=07-12-2026&importe=121.00"
    )
    non_vf = build_qr_url("B12345674", "FAC/2026/1", "07-12-2026", "121.00", verifactu=False)
    assert "ValidarQRNoVerifactu?" in non_vf


def test_xml_gate_valid_alta_and_xxe_rejection() -> None:
    huella = compute_alta_hash(
        "B12345674",
        "FAC-2026-0001",
        "07-12-2026",
        "F1",
        "21.00",
        "121.00",
        "",
        "2026-12-07T14:30:00+01:00",
    )
    xml_doc = f"""<?xml version="1.0" encoding="UTF-8"?>
    <RegistroFacturacion>
      <RegistroAlta>
        <IDFactura>
          <IDEmisorFactura>B12345674</IDEmisorFactura>
          <NumSerieFactura>FAC-2026-0001</NumSerieFactura>
          <FechaExpedicionFactura>07-12-2026</FechaExpedicionFactura>
        </IDFactura>
        <TipoFactura>F1</TipoFactura>
        <CuotaTotal>21.00</CuotaTotal>
        <ImporteTotal>121.00</ImporteTotal>
        <Encadenamiento><PrimerRegistro>S</PrimerRegistro></Encadenamiento>
        <FechaHoraHusoGenRegistro>2026-12-07T14:30:00+01:00</FechaHoraHusoGenRegistro>
        <Huella>{huella}</Huella>
      </RegistroAlta>
    </RegistroFacturacion>"""
    res = validate_verifactu_xml(xml_doc)
    assert res.valid is True
    assert res.computed_hash == huella
    assert "ValidarQR?" in res.qr_url

    xxe_doc = '<!DOCTYPE foo [<!ENTITY xxe "bar">]><RegistroAlta/>'
    xxe_res = validate_verifactu_xml(xxe_doc)
    assert xxe_res.valid is False
    assert any("DOCTYPE" in err for err in xxe_res.errors)


def test_license_guard_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("VERIFACTU_GATE_ENFORCE_LICENSE", raising=False)
    assert check_license().authorized is True
    assert check_license().tier == "community-seed"

    monkeypatch.setenv("VERIFACTU_GATE_ENFORCE_LICENSE", "1")
    monkeypatch.delenv("VERIFACTU_GATE_LICENSE", raising=False)
    assert check_license().authorized is False

    secret = "test-secret"
    payload = "verifactu_gate_live_tenant1"
    sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    monkeypatch.setenv("VERIFACTU_GATE_SIGNING_SECRET", secret)
    assert check_license(f"{payload}.{sig}").authorized is True
    assert check_license(f"{payload}.deadbeef").authorized is False


def test_verify_chain_alta_then_anulacion() -> None:
    h1 = compute_alta_hash(
        "B12345674", "F-1", "07-12-2026", "F1", "21.00", "121.00", "", "2026-12-07T10:00:00+01:00"
    )
    h2 = compute_anulacion_hash(
        "B12345674", "F-1", "07-12-2026", h1, "2026-12-07T11:00:00+01:00"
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
            AnulacionRecord("B12345674", "F-1", "07-12-2026", "2026-12-07T11:00:00+01:00", h1, h2),
        ]
    )
    assert res.valid is True
    assert res.computed_hashes == (h1, h2)
