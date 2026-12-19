"""Core Spain AEAT Veri*factu validation, chained SHA-256 hashing, and XML gate."""

from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from decimal import Decimal, InvalidOperation
from urllib.parse import quote

from .models import (
    VALID_TIPO_FACTURA,
    AltaRecord,
    AnulacionRecord,
    ChainIssue,
    ChainVerificationResult,
    NifValidationResult,
    XmlGateResult,
)

_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
_CIF_CONTROL_LETTERS = "JABCDEFGHI"
_CIF_LETTER_ONLY = frozenset("KPQSNWR")
_CIF_DIGIT_ONLY = frozenset("ABEH")
_CIF_PREFIXES = frozenset("ABCDEFGHJNPQRSUVW")
_SPECIAL_PREFIXES = frozenset("KLM")
_NIE_MAP = {"X": "0", "Y": "1", "Z": "2"}

_DATE_RE = re.compile(r"^(\d{2})-(\d{2})-(\d{4})$")
_HEX64_RE = re.compile(r"^[0-9A-Fa-f]{64}$")
_UNSAFE_XML_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)\b", re.IGNORECASE)


def validate_nif(raw: str) -> NifValidationResult:
    """Validate a Spanish DNI, NIE, CIF, or special NIF (K/L/M)."""
    norm = re.sub(r"[\s-]+", "", raw.strip().upper())
    if len(norm) != 9:
        return NifValidationResult(
            valid=False,
            kind="INVALID",
            normalized=norm,
            reason="NIF/CIF must be exactly 9 characters",
        )

    # DNI: 8 digits + 1 letter
    if norm[:8].isdigit() and norm[8].isalpha():
        expected = _DNI_LETTERS[int(norm[:8]) % 23]
        if norm[8] == expected:
            return NifValidationResult(
                valid=True,
                kind="DNI",
                normalized=norm,
                reason="Valid DNI",
            )
        return NifValidationResult(
            valid=False,
            kind="INVALID",
            normalized=norm,
            reason=f"Invalid DNI check letter; expected {expected}",
        )

    # NIE: [XYZ] + 7 digits + 1 letter
    if norm[0] in _NIE_MAP and norm[1:8].isdigit() and norm[8].isalpha():
        combined = _NIE_MAP[norm[0]] + norm[1:8]
        expected = _DNI_LETTERS[int(combined) % 23]
        if norm[8] == expected:
            return NifValidationResult(
                valid=True,
                kind="NIE",
                normalized=norm,
                reason="Valid NIE",
            )
        return NifValidationResult(
            valid=False,
            kind="INVALID",
            normalized=norm,
            reason=f"Invalid NIE check letter; expected {expected}",
        )

    # CIF or Special NIF (K, L, M)
    if (norm[0] in _CIF_PREFIXES or norm[0] in _SPECIAL_PREFIXES) and norm[1:8].isdigit():
        even_sum = 0
        odd_sum = 0
        for idx, ch in enumerate(norm[1:8]):
            digit = int(ch)
            if idx % 2 == 1:
                even_sum += digit
            else:
                prod = digit * 2
                odd_sum += (prod // 10) + (prod % 10)
        total = even_sum + odd_sum
        control_digit = (10 - (total % 10)) % 10
        expected_digit = str(control_digit)
        expected_letter = _CIF_CONTROL_LETTERS[control_digit]

        if norm[0] in _CIF_LETTER_ONLY:
            ok = norm[8] == expected_letter
        elif norm[0] in _CIF_DIGIT_ONLY:
            ok = norm[8] == expected_digit
        else:
            ok = norm[8] in (expected_digit, expected_letter)

        kind = "SPECIAL" if norm[0] in _SPECIAL_PREFIXES else "CIF"
        if ok:
            return NifValidationResult(
                valid=True,
                kind=kind,
                normalized=norm,
                reason="Valid CIF/Special NIF",
            )
        return NifValidationResult(
            valid=False,
            kind="INVALID",
            normalized=norm,
            reason=f"Invalid CIF control char; expected {expected_digit} or {expected_letter}",
        )

    return NifValidationResult(
        valid=False,
        kind="INVALID",
        normalized=norm,
        reason="Unrecognized Spanish NIF/CIF/NIE format",
    )


def canonical_alta_payload(
    nif_emisor: str,
    num_serie: str,
    fecha_expedicion: str,
    tipo_factura: str,
    cuota_total: str,
    importe_total: str,
    huella_anterior: str,
    fecha_hora_gen: str,
) -> str:
    """Build canonical AEAT Veri*factu RegistroAlta key-value string."""
    return (
        f"IDEmisorFactura={nif_emisor.strip()}"
        f"&NumSerieFactura={num_serie.strip()}"
        f"&FechaExpedicionFactura={fecha_expedicion.strip()}"
        f"&TipoFactura={tipo_factura.strip()}"
        f"&CuotaTotal={cuota_total.strip()}"
        f"&ImporteTotal={importe_total.strip()}"
        f"&Huella={huella_anterior.strip()}"
        f"&FechaHoraHusoGenRegistro={fecha_hora_gen.strip()}"
    )


def compute_alta_hash(
    nif_emisor: str,
    num_serie: str,
    fecha_expedicion: str,
    tipo_factura: str,
    cuota_total: str,
    importe_total: str,
    huella_anterior: str,
    fecha_hora_gen: str,
) -> str:
    """Compute uppercase SHA-256 Huella for RegistroAlta."""
    payload = canonical_alta_payload(
        nif_emisor=nif_emisor,
        num_serie=num_serie,
        fecha_expedicion=fecha_expedicion,
        tipo_factura=tipo_factura,
        cuota_total=cuota_total,
        importe_total=importe_total,
        huella_anterior=huella_anterior,
        fecha_hora_gen=fecha_hora_gen,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest().upper()


def canonical_anulacion_payload(
    nif_emisor: str,
    num_serie: str,
    fecha_expedicion: str,
    huella_anterior: str,
    fecha_hora_gen: str,
) -> str:
    """Build canonical AEAT Veri*factu RegistroAnulacion key-value string."""
    return (
        f"IDEmisorFacturaAnulada={nif_emisor.strip()}"
        f"&NumSerieFacturaAnulada={num_serie.strip()}"
        f"&FechaExpedicionFacturaAnulada={fecha_expedicion.strip()}"
        f"&Huella={huella_anterior.strip()}"
        f"&FechaHoraHusoGenRegistro={fecha_hora_gen.strip()}"
    )


def compute_anulacion_hash(
    nif_emisor: str,
    num_serie: str,
    fecha_expedicion: str,
    huella_anterior: str,
    fecha_hora_gen: str,
) -> str:
    """Compute uppercase SHA-256 Huella for RegistroAnulacion."""
    payload = canonical_anulacion_payload(
        nif_emisor=nif_emisor,
        num_serie=num_serie,
        fecha_expedicion=fecha_expedicion,
        huella_anterior=huella_anterior,
        fecha_hora_gen=fecha_hora_gen,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest().upper()


def build_qr_url(
    nif: str,
    num_serie: str,
    fecha_expedicion: str,
    importe_total: str,
    verifactu: bool = True,
) -> str:
    """Build official AEAT Veri*factu QR verification URL."""
    endpoint = "ValidarQR" if verifactu else "ValidarQRNoVerifactu"
    return (
        f"https://www2.agenciatributaria.gob.es/wlpl/TIKE-CONT/{endpoint}"
        f"?nif={quote(nif.strip(), safe='-_.~')}"
        f"&numserie={quote(num_serie.strip(), safe='-_.~')}"
        f"&fecha={quote(fecha_expedicion.strip(), safe='-_.~')}"
        f"&importe={quote(importe_total.strip(), safe='-_.~')}"
    )


def _is_valid_aeat_date(value: str) -> bool:
    match = _DATE_RE.match(value.strip())
    if not match:
        return False
    day, month, year = int(match.group(1)), int(match.group(2)), int(match.group(3))
    try:
        datetime(year=year, month=month, day=day)
    except ValueError:
        return False
    return True


def _is_valid_iso_tz(value: str) -> bool:
    raw = value.strip()
    if "T" not in raw:
        return False
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return False
    return parsed.tzinfo is not None


def _is_valid_decimal(value: str) -> bool:
    try:
        dec = Decimal(value.strip())
    except (InvalidOperation, ValueError):
        return False
    return dec.is_finite()


def verify_chain(
    records: list[AltaRecord | AnulacionRecord],
    initial_prev_hash: str = "",
) -> ChainVerificationResult:
    """Verify NIF/CIF, field formats, and chained SHA-256 Huella across records."""
    issues: list[ChainIssue] = []
    computed_hashes: list[str] = []
    expected_prev = initial_prev_hash.strip().upper()

    for idx, rec in enumerate(records):
        nif_res = validate_nif(rec.nif_emisor)
        if not nif_res.valid:
            issues.append(ChainIssue(index=idx, code="INVALID_NIF", message=nif_res.reason))

        if not rec.num_serie.strip():
            issues.append(
                ChainIssue(index=idx, code="EMPTY_NUM_SERIE", message="NumSerieFactura is empty")
            )

        if not _is_valid_aeat_date(rec.fecha_expedicion):
            issues.append(
                ChainIssue(
                    index=idx,
                    code="INVALID_DATE",
                    message=f"Expected DD-MM-YYYY date, got {rec.fecha_expedicion!r}",
                )
            )

        if not _is_valid_iso_tz(rec.fecha_hora_gen):
            issues.append(
                ChainIssue(
                    index=idx,
                    code="INVALID_TIMESTAMP",
                    message=f"Expected ISO-8601 datetime with timezone, got {rec.fecha_hora_gen!r}",
                )
            )

        declared_prev = rec.huella_anterior.strip().upper()
        if declared_prev != expected_prev:
            issues.append(
                ChainIssue(
                    index=idx,
                    code="CHAIN_BREAK",
                    message=f"Expected previous hash {expected_prev!r}, got {declared_prev!r}",
                )
            )

        if isinstance(rec, AltaRecord):
            if rec.tipo_factura.strip() not in VALID_TIPO_FACTURA:
                issues.append(
                    ChainIssue(
                        index=idx,
                        code="INVALID_TIPO_FACTURA",
                        message=f"Unsupported TipoFactura {rec.tipo_factura!r}",
                    )
                )
            if not _is_valid_decimal(rec.cuota_total):
                issues.append(
                    ChainIssue(
                        index=idx,
                        code="INVALID_CUOTA",
                        message=f"Invalid decimal CuotaTotal {rec.cuota_total!r}",
                    )
                )
            if not _is_valid_decimal(rec.importe_total):
                issues.append(
                    ChainIssue(
                        index=idx,
                        code="INVALID_IMPORTE",
                        message=f"Invalid decimal ImporteTotal {rec.importe_total!r}",
                    )
                )
            computed = compute_alta_hash(
                nif_emisor=rec.nif_emisor,
                num_serie=rec.num_serie,
                fecha_expedicion=rec.fecha_expedicion,
                tipo_factura=rec.tipo_factura,
                cuota_total=rec.cuota_total,
                importe_total=rec.importe_total,
                huella_anterior=declared_prev,
                fecha_hora_gen=rec.fecha_hora_gen,
            )
        else:
            computed = compute_anulacion_hash(
                nif_emisor=rec.nif_emisor,
                num_serie=rec.num_serie,
                fecha_expedicion=rec.fecha_expedicion,
                huella_anterior=declared_prev,
                fecha_hora_gen=rec.fecha_hora_gen,
            )

        declared = rec.huella.strip().upper()
        if declared and declared != computed:
            issues.append(
                ChainIssue(
                    index=idx,
                    code="HASH_MISMATCH",
                    message=f"Declared Huella {declared} != computed {computed}",
                )
            )
        elif rec.huella.strip() and not _HEX64_RE.match(rec.huella.strip()):
            issues.append(
                ChainIssue(
                    index=idx,
                    code="MALFORMED_HASH",
                    message="Declared Huella is not a 64-char hex string",
                )
            )

        computed_hashes.append(computed)
        expected_prev = computed

    return ChainVerificationResult(
        valid=len(issues) == 0,
        record_count=len(records),
        computed_hashes=tuple(computed_hashes),
        issues=tuple(issues),
    )


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def _find_first_text(root: ET.Element, target_local: str) -> str:
    for elem in root.iter():
        if _local_name(elem.tag) == target_local and elem.text is not None:
            return elem.text.strip()
    return ""


def _find_child_text(parent: ET.Element, target_local: str) -> str:
    for elem in parent.iter():
        if _local_name(elem.tag) == target_local and elem.text is not None:
            return elem.text.strip()
    return ""


def validate_verifactu_xml(
    xml_text: str,
    expected_prev_hash: str | None = None,
    verifactu_qr: bool = True,
) -> XmlGateResult:
    """Parse and validate an AEAT Veri*factu RegistroAlta or RegistroAnulacion XML document."""
    if not xml_text.strip():
        return XmlGateResult(
            valid=False,
            record_type="UNKNOWN",
            nif_emisor="",
            num_serie="",
            fecha_expedicion="",
            declared_hash="",
            computed_hash="",
            previous_hash="",
            qr_url="",
            errors=("Empty XML payload",),
        )

    if _UNSAFE_XML_RE.search(xml_text):
        return XmlGateResult(
            valid=False,
            record_type="UNKNOWN",
            nif_emisor="",
            num_serie="",
            fecha_expedicion="",
            declared_hash="",
            computed_hash="",
            previous_hash="",
            qr_url="",
            errors=("XML DOCTYPE/ENTITY declarations are forbidden",),
        )

    try:
        root = ET.fromstring(xml_text)  # nosec B314
    except ET.ParseError as exc:
        return XmlGateResult(
            valid=False,
            record_type="UNKNOWN",
            nif_emisor="",
            num_serie="",
            fecha_expedicion="",
            declared_hash="",
            computed_hash="",
            previous_hash="",
            qr_url="",
            errors=(f"XML parse error: {exc}",),
        )

    alta_node = next((e for e in root.iter() if _local_name(e.tag) == "RegistroAlta"), None)
    anulacion_node = next(
        (e for e in root.iter() if _local_name(e.tag) == "RegistroAnulacion"), None
    )

    if alta_node is None and anulacion_node is None:
        return XmlGateResult(
            valid=False,
            record_type="UNKNOWN",
            nif_emisor="",
            num_serie="",
            fecha_expedicion="",
            declared_hash="",
            computed_hash="",
            previous_hash="",
            qr_url="",
            errors=("Missing RegistroAlta or RegistroAnulacion element",),
        )

    errors: list[str] = []
    record_node = alta_node if alta_node is not None else anulacion_node
    assert record_node is not None
    record_type = "RegistroAlta" if alta_node is not None else "RegistroAnulacion"

    # Extract previous hash from Encadenamiento/RegistroAnterior/Huella if present
    prev_hash = ""
    for elem in record_node.iter():
        if _local_name(elem.tag) == "RegistroAnterior":
            prev_hash = _find_child_text(elem, "Huella").upper()
            break

    # Extract record Huella (direct or last Huella outside RegistroAnterior)
    declared_hash = ""
    for elem in record_node:
        if _local_name(elem.tag) == "Huella" and elem.text is not None:
            declared_hash = elem.text.strip().upper()
            break
    if not declared_hash:
        # Fallback: search all Huella elements not under RegistroAnterior
        for elem in record_node.iter():
            if _local_name(elem.tag) == "Huella" and elem.text is not None:
                candidate = elem.text.strip().upper()
                if candidate != prev_hash:
                    declared_hash = candidate

    fecha_hora_gen = _find_first_text(record_node, "FechaHoraHusoGenRegistro")

    if record_type == "RegistroAlta":
        nif_emisor = _find_first_text(record_node, "IDEmisorFactura")
        num_serie = _find_first_text(record_node, "NumSerieFactura")
        fecha_expedicion = _find_first_text(record_node, "FechaExpedicionFactura")
        tipo_factura = _find_first_text(record_node, "TipoFactura")
        cuota_total = _find_first_text(record_node, "CuotaTotal")
        importe_total = _find_first_text(record_node, "ImporteTotal")

        rec: AltaRecord | AnulacionRecord = AltaRecord(
            nif_emisor=nif_emisor,
            num_serie=num_serie,
            fecha_expedicion=fecha_expedicion,
            tipo_factura=tipo_factura,
            cuota_total=cuota_total,
            importe_total=importe_total,
            fecha_hora_gen=fecha_hora_gen,
            huella_anterior=prev_hash,
            huella=declared_hash,
        )
        qr_url = (
            build_qr_url(nif_emisor, num_serie, fecha_expedicion, importe_total, verifactu_qr)
            if nif_emisor and num_serie and fecha_expedicion and importe_total
            else ""
        )
    else:
        nif_emisor = _find_first_text(record_node, "IDEmisorFacturaAnulada")
        num_serie = _find_first_text(record_node, "NumSerieFacturaAnulada")
        fecha_expedicion = _find_first_text(record_node, "FechaExpedicionFacturaAnulada")
        rec = AnulacionRecord(
            nif_emisor=nif_emisor,
            num_serie=num_serie,
            fecha_expedicion=fecha_expedicion,
            fecha_hora_gen=fecha_hora_gen,
            huella_anterior=prev_hash,
            huella=declared_hash,
        )
        qr_url = ""

    anchor = expected_prev_hash.strip().upper() if expected_prev_hash is not None else prev_hash
    chain_res = verify_chain([rec], initial_prev_hash=anchor)
    for issue in chain_res.issues:
        errors.append(f"{issue.code}: {issue.message}")

    if not declared_hash:
        errors.append("MISSING_HUELLA: XML record is missing <Huella>")

    computed_hash = chain_res.computed_hashes[0] if chain_res.computed_hashes else ""
    return XmlGateResult(
        valid=len(errors) == 0,
        record_type=record_type,
        nif_emisor=nif_emisor,
        num_serie=num_serie,
        fecha_expedicion=fecha_expedicion,
        declared_hash=declared_hash,
        computed_hash=computed_hash,
        previous_hash=prev_hash,
        qr_url=qr_url,
        errors=tuple(errors),
    )
