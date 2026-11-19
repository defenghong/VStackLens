from __future__ import annotations

import socket
import ssl
import traceback
from typing import Any


def exception_category(exc: Exception) -> str:
    name = type(exc).__name__.casefold()
    text = f"{name} {exc}".casefold()
    if isinstance(exc, ssl.SSLCertVerificationError) or "certificate verify" in text:
        return "certificate_verification_failed"
    if "nopermission" in name or "no permission" in text or "permission denied" in text:
        return "permission_denied"
    if "invalidlogin" in name or "notauthenticated" in name or "authentication" in name:
        return "authentication_failed"
    if isinstance(exc, ImportError):
        return "dependency_missing"
    if "methodnotfound" in name or "notsupported" in name or "not supported" in text or "unsupported" in text:
        return "unsupported"
    if isinstance(exc, (TimeoutError, socket.timeout)) or "timed out" in text or "timeout" in name:
        return "timeout"
    if isinstance(exc, (ConnectionError, OSError, ssl.SSLError)):
        return "connection_error"
    return "api_error"


def permission_failure(detail: Any) -> bool:
    if isinstance(detail, dict):
        if detail.get("missing_privilege_id") or detail.get("missing_privilege_ids"):
            return True
        return any(permission_failure(value) for value in detail.values())
    if isinstance(detail, list):
        return any(permission_failure(value) for value in detail)
    return isinstance(detail, str) and (detail.casefold() == "permission_denied" or detail.casefold().endswith("nopermission"))


def exception_details(exc: Exception, *, secrets: tuple[str, ...] = (), context: str = "") -> dict[str, Any]:
    from vstacklens.application.artifact_safety import redact_credentials

    def redact(value: str) -> str:
        return redact_credentials(value, *secrets)

    return {
        "context": redact(context),
        "category": exception_category(exc),
        "error_type": type(exc).__name__,
        "exception_type": f"{type(exc).__module__}.{type(exc).__qualname__}",
        "message": redact(str(exc)),
        "exception_repr": redact(repr(exc)),
        "traceback": redact("".join(traceback.format_exception(exc))),
        "missing_privilege_id": str(getattr(exc, "privilegeId", "") or ""),
    }
