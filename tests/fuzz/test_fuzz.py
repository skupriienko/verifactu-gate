"""Fuzz tests for malformed NIFs, XML payloads, and MCP frame limits."""

from __future__ import annotations

import json
import random

from verifactu_xml_hash_gate import validate_nif, validate_verifactu_xml
from verifactu_xml_hash_gate.mcp_server import MAX_FRAME_BYTES, handle_request


def test_fuzz_malformed_nifs_never_raise() -> None:
    rng = random.Random(99)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-!@# "
    for _ in range(100):
        length = rng.randint(0, 14)
        candidate = "".join(rng.choice(alphabet) for _ in range(length))
        res = validate_nif(candidate)
        assert isinstance(res.valid, bool)
        assert res.kind in {"DNI", "NIE", "CIF", "SPECIAL", "INVALID"}


def test_fuzz_malformed_xml_returns_structured_errors() -> None:
    samples = [
        "",
        "   \n\t ",
        "<unclosed>",
        "<RegistroAlta><Huella>abc</Huella></RegistroAlta>",
        "<OtherRoot><Foo>bar</Foo></OtherRoot>",
        "<!ENTITY lol 'lol'><RegistroAlta/>",
    ]
    for sample in samples:
        res = validate_verifactu_xml(sample)
        assert res.valid is False
        assert len(res.errors) >= 1


def test_fuzz_mcp_oversized_and_invalid_json_frames() -> None:
    oversized = "x" * (MAX_FRAME_BYTES + 1)
    err_frame = handle_request(oversized)
    assert err_frame is not None
    assert err_frame["error"]["code"] == -32000

    bad_json = handle_request("{not-valid-json")
    assert bad_json is not None
    assert bad_json["error"]["code"] == -32700

    bad_rpc = handle_request(json.dumps({"jsonrpc": "1.0", "id": 1, "method": "ping"}))
    assert bad_rpc is not None
    assert bad_rpc["error"]["code"] == -32600
