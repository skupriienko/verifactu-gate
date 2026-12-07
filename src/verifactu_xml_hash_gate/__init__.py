"""Spain AEAT Veri*factu Alta/Anulacion Chained SHA-256, NIF/CIF, and QR XML Gate."""

from .engine import (
    build_qr_url,
    canonical_alta_payload,
    canonical_anulacion_payload,
    compute_alta_hash,
    compute_anulacion_hash,
    validate_nif,
    validate_verifactu_xml,
    verify_chain,
)
from .license_guard import LicenseStatus, check_license
from .models import (
    VALID_TIPO_FACTURA,
    AltaRecord,
    AnulacionRecord,
    ChainIssue,
    ChainVerificationResult,
    NifValidationResult,
    XmlGateResult,
)

__all__ = [
    "AltaRecord",
    "AnulacionRecord",
    "ChainIssue",
    "ChainVerificationResult",
    "LicenseStatus",
    "NifValidationResult",
    "VALID_TIPO_FACTURA",
    "XmlGateResult",
    "build_qr_url",
    "canonical_alta_payload",
    "canonical_anulacion_payload",
    "check_license",
    "compute_alta_hash",
    "compute_anulacion_hash",
    "validate_nif",
    "validate_verifactu_xml",
    "verify_chain",
]

__version__ = "0.1.0"
