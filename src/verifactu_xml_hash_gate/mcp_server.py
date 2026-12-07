"""MCP 2026-07-28 stdio JSON-RPC 2.0 server for verifactu-xml-hash-gate."""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from . import __version__
from .engine import (
    build_qr_url,
    compute_alta_hash,
    compute_anulacion_hash,
    validate_nif,
    validate_verifactu_xml,
    verify_chain,
)
from .models import AltaRecord, AnulacionRecord

MCP_PROTOCOL_VERSION = "2026-07-28"
MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB guard

TOOLS: list[dict[str, Any]] = [
    {
        "name": "validate_nif",
        "description": "Validate a Spanish DNI, NIE, CIF, or special NIF check digit.",
        "inputSchema": {
            "type": "object",
            "properties": {"nif": {"type": "string"}},
            "required": ["nif"],
        },
    },
    {
        "name": "compute_alta_hash",
        "description": "Compute AEAT Veri*factu RegistroAlta canonical SHA-256 Huella.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nif_emisor": {"type": "string"},
                "num_serie": {"type": "string"},
                "fecha_expedicion": {"type": "string"},
                "tipo_factura": {"type": "string"},
                "cuota_total": {"type": "string"},
                "importe_total": {"type": "string"},
                "huella_anterior": {"type": "string"},
                "fecha_hora_gen": {"type": "string"},
            },
            "required": [
                "nif_emisor",
                "num_serie",
                "fecha_expedicion",
                "tipo_factura",
                "cuota_total",
                "importe_total",
                "fecha_hora_gen",
            ],
        },
    },
    {
        "name": "compute_anulacion_hash",
        "description": "Compute AEAT Veri*factu RegistroAnulacion canonical SHA-256 Huella.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nif_emisor": {"type": "string"},
                "num_serie": {"type": "string"},
                "fecha_expedicion": {"type": "string"},
                "huella_anterior": {"type": "string"},
                "fecha_hora_gen": {"type": "string"},
            },
            "required": ["nif_emisor", "num_serie", "fecha_expedicion", "fecha_hora_gen"],
        },
    },
    {
        "name": "build_qr_url",
        "description": "Generate official AEAT Veri*factu ValidarQR URL for an invoice.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "nif": {"type": "string"},
                "num_serie": {"type": "string"},
                "fecha_expedicion": {"type": "string"},
                "importe_total": {"type": "string"},
                "verifactu": {"type": "boolean"},
            },
            "required": ["nif", "num_serie", "fecha_expedicion", "importe_total"],
        },
    },
    {
        "name": "validate_xml_gate",
        "description": "Validate Veri*factu XML payload, verify Huella, and build QR URL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "xml_text": {"type": "string"},
                "expected_prev_hash": {"type": "string"},
                "verifactu_qr": {"type": "boolean"},
            },
            "required": ["xml_text"],
        },
    },
    {
        "name": "verify_record_chain",
        "description": "Verify chained SHA-256 Huella integrity across Alta/Anulacion records.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "records": {"type": "array", "items": {"type": "object"}},
                "initial_prev_hash": {"type": "string"},
            },
            "required": ["records"],
        },
    },
]


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "validate_nif":
        return validate_nif(str(args["nif"])).to_dict()

    if name == "compute_alta_hash":
        huella = compute_alta_hash(
            nif_emisor=str(args["nif_emisor"]),
            num_serie=str(args["num_serie"]),
            fecha_expedicion=str(args["fecha_expedicion"]),
            tipo_factura=str(args["tipo_factura"]),
            cuota_total=str(args["cuota_total"]),
            importe_total=str(args["importe_total"]),
            huella_anterior=str(args.get("huella_anterior", "")),
            fecha_hora_gen=str(args["fecha_hora_gen"]),
        )
        return {"huella": huella}

    if name == "compute_anulacion_hash":
        huella = compute_anulacion_hash(
            nif_emisor=str(args["nif_emisor"]),
            num_serie=str(args["num_serie"]),
            fecha_expedicion=str(args["fecha_expedicion"]),
            huella_anterior=str(args.get("huella_anterior", "")),
            fecha_hora_gen=str(args["fecha_hora_gen"]),
        )
        return {"huella": huella}

    if name == "build_qr_url":
        url = build_qr_url(
            nif=str(args["nif"]),
            num_serie=str(args["num_serie"]),
            fecha_expedicion=str(args["fecha_expedicion"]),
            importe_total=str(args["importe_total"]),
            verifactu=bool(args.get("verifactu", True)),
        )
        return {"qr_url": url}

    if name == "validate_xml_gate":
        expected_prev = args.get("expected_prev_hash")
        res = validate_verifactu_xml(
            xml_text=str(args["xml_text"]),
            expected_prev_hash=str(expected_prev) if expected_prev is not None else None,
            verifactu_qr=bool(args.get("verifactu_qr", True)),
        )
        return res.to_dict()

    if name == "verify_record_chain":
        raw_records = args.get("records", [])
        if not isinstance(raw_records, list):
            raise ValueError("'records' must be a list")
        parsed: list[AltaRecord | AnulacionRecord] = []
        for item in raw_records:
            if not isinstance(item, dict):
                raise ValueError("Each record must be an object")
            kind = str(item.get("record_type", "Alta")).strip().lower()
            if kind in ("anulacion", "registroanulacion"):
                parsed.append(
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
                parsed.append(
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
        return verify_chain(
            parsed,
            initial_prev_hash=str(args.get("initial_prev_hash", "")),
        ).to_dict()

    raise KeyError(f"Unknown tool: {name}")


def handle_request(raw_line: str) -> dict[str, Any] | None:
    """Process a single JSON-RPC 2.0 request line."""
    if len(raw_line.encode("utf-8")) > MAX_FRAME_BYTES:
        return _jsonrpc_error(None, -32000, "Frame exceeds 4 MiB limit")

    try:
        msg = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        return _jsonrpc_error(None, -32700, f"Parse error: {exc}")

    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request")

    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "notifications/initialized":
        return None

    if method == "initialize":
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "verifactu-xml-hash-gate-mcp",
                    "version": __version__,
                },
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOLS})

    if method == "tools/call":
        if not isinstance(params, dict) or "name" not in params:
            return _jsonrpc_error(req_id, -32602, "Missing tool name")
        tool_name = str(params["name"])
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "Tool arguments must be an object")
        try:
            payload = _call_tool(tool_name, arguments)
        except KeyError as exc:
            return _jsonrpc_error(req_id, -32601, str(exc))
        except (ValueError, TypeError) as exc:
            return _jsonrpc_error(req_id, -32602, f"Invalid arguments: {exc}")
        return _jsonrpc_result(
            req_id,
            {
                "content": [{"type": "text", "text": json.dumps(payload)}],
                "structuredContent": payload,
                "isError": False,
            },
        )

    if req_id is None:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def serve_stdio(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> int:
    """Run MCP 2026-07-28 stdio loop until EOF."""
    while True:
        line = stdin.readline(MAX_FRAME_BYTES + 2)
        if not line:
            break
        stripped = line.rstrip("\r\n")
        if not stripped:
            continue
        response = handle_request(stripped)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
    return 0


def main() -> int:
    """Entrypoint for verifactu-xml-hash-gate-mcp."""
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
