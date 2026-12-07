"""Open-core dual-contour license guard for verifactu-xml-hash-gate."""

from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import asdict, dataclass
from typing import Any

_VALID_PREFIXES = ("verifactu_gate_live_", "verifactu_gate_offline_")


@dataclass(frozen=True, slots=True)
class LicenseStatus:
    """Outcome of checking commercial license enforcement."""

    enforced: bool
    authorized: bool
    tier: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def check_license(token: str | None = None) -> LicenseStatus:
    """Verify commercial license token when VERIFACTU_GATE_ENFORCE_LICENSE=1."""
    enforced = os.environ.get("VERIFACTU_GATE_ENFORCE_LICENSE", "0").strip() == "1"
    if not enforced:
        return LicenseStatus(
            enforced=False,
            authorized=True,
            tier="community-seed",
            reason="Community Seed / Apache-2.0 core mode active (enforcement disabled)",
        )

    env_token = os.environ.get("VERIFACTU_GATE_LICENSE", "")
    raw_token = (token if token is not None else env_token).strip()
    if not raw_token:
        return LicenseStatus(
            enforced=True,
            authorized=False,
            tier="unlicensed",
            reason="VERIFACTU_GATE_LICENSE is required when enforcement is enabled",
        )

    if not any(raw_token.startswith(prefix) for prefix in _VALID_PREFIXES):
        return LicenseStatus(
            enforced=True,
            authorized=False,
            tier="unlicensed",
            reason="Invalid license token prefix",
        )

    signing_secret = os.environ.get("VERIFACTU_GATE_SIGNING_SECRET", "").strip()
    if signing_secret:
        parts = raw_token.rsplit(".", 1)
        if len(parts) != 2:
            return LicenseStatus(
                enforced=True,
                authorized=False,
                tier="unlicensed",
                reason="Signed license token must contain payload.signature",
            )
        payload, sig = parts
        expected = hmac.new(
            signing_secret.encode("utf-8"),
            payload.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(sig.lower(), expected.lower()):
            return LicenseStatus(
                enforced=True,
                authorized=False,
                tier="unlicensed",
                reason="License signature verification failed",
            )

    return LicenseStatus(
        enforced=True,
        authorized=True,
        tier="commercial-enterprise",
        reason="Valid commercial enterprise license token",
    )
