"""Data models for Spain AEAT Veri*factu XML, hash chain, and NIF/CIF validation."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

VALID_TIPO_FACTURA: frozenset[str] = frozenset(
    {"F1", "F2", "F3", "R1", "R2", "R3", "R4", "R5"}
)


@dataclass(frozen=True, slots=True)
class NifValidationResult:
    """Result of Spanish NIF/CIF/NIE validation."""

    valid: bool
    kind: str
    normalized: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AltaRecord:
    """AEAT Veri*factu RegistroAlta billing record."""

    nif_emisor: str
    num_serie: str
    fecha_expedicion: str
    tipo_factura: str
    cuota_total: str
    importe_total: str
    fecha_hora_gen: str
    huella_anterior: str = ""
    huella: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class AnulacionRecord:
    """AEAT Veri*factu RegistroAnulacion cancellation record."""

    nif_emisor: str
    num_serie: str
    fecha_expedicion: str
    fecha_hora_gen: str
    huella_anterior: str = ""
    huella: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ChainIssue:
    """Single validation or chaining error on a Veri*factu record."""

    index: int
    code: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ChainVerificationResult:
    """Result of verifying a sequence of Veri*factu Alta/Anulacion records."""

    valid: bool
    record_count: int
    computed_hashes: tuple[str, ...] = field(default_factory=tuple)
    issues: tuple[ChainIssue, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "record_count": self.record_count,
            "computed_hashes": list(self.computed_hashes),
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True, slots=True)
class XmlGateResult:
    """Result of validating a Veri*factu XML payload and computing its QR URL."""

    valid: bool
    record_type: str
    nif_emisor: str
    num_serie: str
    fecha_expedicion: str
    declared_hash: str
    computed_hash: str
    previous_hash: str
    qr_url: str
    errors: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "record_type": self.record_type,
            "nif_emisor": self.nif_emisor,
            "num_serie": self.num_serie,
            "fecha_expedicion": self.fecha_expedicion,
            "declared_hash": self.declared_hash,
            "computed_hash": self.computed_hash,
            "previous_hash": self.previous_hash,
            "qr_url": self.qr_url,
            "errors": list(self.errors),
        }
