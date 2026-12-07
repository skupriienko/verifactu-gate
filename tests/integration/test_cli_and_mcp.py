"""Integration tests for CLI subcommands, MCP 2026-07-28 stdio, and Rust parity."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

from verifactu_xml_hash_gate import compute_alta_hash
from verifactu_xml_hash_gate.cli import main as cli_main
from verifactu_xml_hash_gate.mcp_server import MCP_PROTOCOL_VERSION, serve_stdio


def test_integration_cli_end_to_end(tmp_path: Path, capsys: object) -> None:
    assert cli_main(["validate-nif", "--nif", "B12345674"]) == 0
    assert cli_main(["validate-nif", "--nif", "B12345679"]) == 1

    huella = compute_alta_hash(
        "B12345674", "F-10", "07-12-2026", "F1", "21.00", "121.00", "", "2026-12-07T14:30:00+01:00"
    )
    xml_path = tmp_path / "alta.xml"
    xml_path.write_text(
        f"""<RegistroAlta>
          <IDEmisorFactura>B12345674</IDEmisorFactura>
          <NumSerieFactura>F-10</NumSerieFactura>
          <FechaExpedicionFactura>07-12-2026</FechaExpedicionFactura>
          <TipoFactura>F1</TipoFactura>
          <CuotaTotal>21.00</CuotaTotal>
          <ImporteTotal>121.00</ImporteTotal>
          <FechaHoraHusoGenRegistro>2026-12-07T14:30:00+01:00</FechaHoraHusoGenRegistro>
          <Huella>{huella}</Huella>
        </RegistroAlta>""",
        encoding="utf-8",
    )
    assert cli_main(["validate-xml", "--xml-file", str(xml_path)]) == 0

    chain_path = tmp_path / "chain.json"
    chain_path.write_text(
        json.dumps(
            [
                {
                    "record_type": "Alta",
                    "nif_emisor": "B12345674",
                    "num_serie": "F-10",
                    "fecha_expedicion": "07-12-2026",
                    "tipo_factura": "F1",
                    "cuota_total": "21.00",
                    "importe_total": "121.00",
                    "fecha_hora_gen": "2026-12-07T14:30:00+01:00",
                    "huella_anterior": "",
                    "huella": huella,
                }
            ]
        ),
        encoding="utf-8",
    )
    assert cli_main(["verify-chain", "--chain-file", str(chain_path)]) == 0
    assert cli_main(["check-license"]) == 0


def test_integration_mcp_stdio_session() -> None:
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "validate_nif", "arguments": {"nif": "B12345674"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "arguments": {},
            "params": {
                "name": "compute_alta_hash",
                "arguments": {
                    "nif_emisor": "B12345674",
                    "num_serie": "F-1",
                    "fecha_expedicion": "07-12-2026",
                    "tipo_factura": "F1",
                    "cuota_total": "21.00",
                    "importe_total": "121.00",
                    "fecha_hora_gen": "2026-12-07T14:30:00+01:00",
                },
            },
        },
    ]
    stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
    stdout = io.StringIO()
    assert serve_stdio(stdin=stdin, stdout=stdout) == 0

    lines = [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 5
    assert lines[0]["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert lines[1]["result"] == {}
    assert len(lines[2]["result"]["tools"]) >= 4
    assert lines[3]["result"]["structuredContent"]["valid"] is True
    assert len(lines[4]["result"]["structuredContent"]["huella"]) == 64


def test_integration_rust_cargo_test_passes() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    manifest = repo_root / "rust" / "Cargo.toml"
    proc = subprocess.run(
        ["cargo", "test", "--manifest-path", str(manifest)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
