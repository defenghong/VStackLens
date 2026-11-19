"""Single transport policy for connections to inspected VMware products."""
from __future__ import annotations

import ssl

# The application operator's policy applies to every inspected VMware target.
# Keep this in one place so individual credentials cannot silently change it.
VERIFY_PEER_CERTIFICATE = False


def verify_peer_certificate() -> bool:
    return bool(VERIFY_PEER_CERTIFICATE)


def create_ssl_context() -> ssl.SSLContext:
    if verify_peer_certificate():
        return ssl.create_default_context()
    context = ssl._create_unverified_context()  # noqa: SLF001 - explicit global application policy.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context
