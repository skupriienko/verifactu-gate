"""CLI entrypoint for verifactu-xml-hash-gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .engine import (
    build_qr_url,
    compute_alta_hash,
    compute_anulacion_hash,
    validate_nif,
    validate_verifactu_xml,
    verify_chain,
)
from .license_guard import check_license
from .models import AltaRecord, AnulacionRecord


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verifactu-xml-hash-gate",
        description="Spain AEAT Veri*factu Chained SHA-256, NIF/CIF, and QR XML Gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_nif = sub.add_parser("validate-nif", help="Validate a Spanish NIF/CIF/NIE")
    p_nif.add_argument("--nif", required=True, help="NIF, CIF, or NIE string")

    p_alta = sub.add_parser("hash-alta", help="Compute RegistroAlta SHA-256 Huella")
    p_alta.add_argument("--nif", required=True)
    p_alta.add_argument("--num-serie", required=True)
    p_alta.add_argument("--fecha", required=True, help="DD-MM-YYYY")
    p_alta.add_argument("--tipo", required=True, help="F1..F3, R1..R5")
    p_alta.add_argument("--cuota", required=True)
    p_alta.add_argument("--importe", required=True)
    p_alta.add_argument("--fecha-hora", required=True, help="ISO-8601 with timezone")
    p_alta.add_argument("--prev-hash", default="")

    p_anul = sub.add_parser("hash-anulacion", help="Compute RegistroAnulacion SHA-256 Huella")
    p_anul.add_argument("--nif", required=True)
    p_anul.add_argument("--num-serie", required=True)
    p_anul.add_argument("--fecha", required=True, help="DD-MM-YYYY")
    p_anul.add_argument("--fecha-hora", required=True, help="ISO-8601 with timezone")
    p_anul.add_argument("--prev-hash", default="")

    p_qr = sub.add_parser("qr-url", help="Build AEAT Veri*factu QR verification URL")
    p_qr.add_argument("--nif", required=True)
    p_qr.add_argument("--num-serie", required=True)
    p_qr.add_argument("--fecha", required=True, help="DD-MM-YYYY")
    p_qr.add_argument("--importe", required=True)
    p_qr.add_argument("--no-verifactu", action="store_true")

    p_xml = sub.add_parser("validate-xml", help="Validate Veri*factu XML payload")
    p_xml.add_argument("--xml-file", required=True, type=Path)
    p_xml.add_argument("--expected-prev-hash", default=None)
    p_xml.add_argument("--no-verifactu", action="store_true")

    p_chain = sub.add_parser("verify-chain", help="Verify a JSON chain of Alta/Anulacion records")
    p_chain.add_argument("--chain-file", required=True, type=Path)
    p_chain.add_argument("--initial-prev-hash", default="")

    p_lic = sub.add_parser("check-license", help="Check commercial license enforcement status")
    p_lic.add_argument("--token", default=None)

    return parser


def _parse_chain_records(raw_items: list[dict[str, Any]]) -> list[AltaRecord | AnulacionRecord]:
    records: list[AltaRecord | AnulacionRecord] = []
    for item in raw_items:
        kind = str(item.get("record_type", "Alta")).strip().lower()
        if kind in ("anulacion", "registroanulacion"):
            records.append(
                AnulacionRecord(
                    nif_emisor=str(item.get("nif_emisor", "")),
                    num_serie=str(item.get("num_serie", "")),
                    fecha_expedicion=str(item.get("fecha_expedicion", "")),
                    fecha_hora_gen=str(item.get("fecha_hora_gen", "")),
                    huella_anterior=str(item.get("huella_anterior", "")),
                    huella=str(item.get("huella", "")),
                )
            )
        else:
            records.append(
                AltaRecord(
                    nif_emisor=str(item.get("nif_emisor", "")),
                    num_serie=str(item.get("num_serie", "")),
                    fecha_expedicion=str(item.get("fecha_expedicion", "")),
                    tipo_factura=str(item.get("tipo_factura", "")),
                    cuota_total=str(item.get("cuota_total", "")),
                    importe_total=str(item.get("importe_total", "")),
                    fecha_hora_gen=str(item.get("fecha_hora_gen", "")),
                    huella_anterior=str(item.get("huella_anterior", "")),
                    huella=str(item.get("huella", "")),
                )
            )
    return records


def main(argv: list[str] | None = None) -> int:
    """Run CLI and return POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "validate-nif":
        res = validate_nif(args.nif)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.valid else 1

    if args.command == "hash-alta":
        huella = compute_alta_hash(
            nif_emisor=args.nif,
            num_serie=args.num_serie,
            fecha_expedicion=args.fecha,
            tipo_factura=args.tipo,
            cuota_total=args.cuota,
            importe_total=args.importe,
            huella_anterior=args.prev_hash,
            fecha_hora_gen=args.fecha_hora,
        )
        print(json.dumps({"huella": huella}, indent=2))
        return 0

    if args.command == "hash-anulacion":
        huella = compute_anulacion_hash(
            nif_emisor=args.nif,
            num_serie=args.num_serie,
            fecha_expedicion=args.fecha,
            huella_anterior=args.prev_hash,
            fecha_hora_gen=args.fecha_hora,
        )
        print(json.dumps({"huella": huella}, indent=2))
        return 0

    if args.command == "qr-url":
        url = build_qr_url(
            nif=args.nif,
            num_serie=args.num_serie,
            fecha_expedicion=args.fecha,
            importe_total=args.importe,
            verifactu=not args.no_verifactu,
        )
        print(json.dumps({"qr_url": url}, indent=2))
        return 0

    if args.command == "validate-xml":
        xml_text = args.xml_file.read_text(encoding="utf-8")
        gate_res = validate_verifactu_xml(
            xml_text=xml_text,
            expected_prev_hash=args.expected_prev_hash,
            verifactu_qr=not args.no_verifactu,
        )
        print(json.dumps(gate_res.to_dict(), indent=2))
        return 0 if gate_res.valid else 1

    if args.command == "verify-chain":
        raw = json.loads(args.chain_file.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            print(json.dumps({"error": "Chain file must contain a JSON array"}), file=sys.stderr)
            return 1
        records = _parse_chain_records(raw)
        chain_res = verify_chain(records, initial_prev_hash=args.initial_prev_hash)
        print(json.dumps(chain_res.to_dict(), indent=2))
        return 0 if chain_res.valid else 1

    if args.command == "check-license":
        status = check_license(token=args.token)
        print(json.dumps(status.to_dict(), indent=2))
        return 0 if status.authorized else 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
