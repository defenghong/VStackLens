"""Read the peer certificate before the user approves standalone registration."""
from __future__ import annotations

import hashlib
import socket
from urllib.parse import urlsplit

from vstacklens.collection.tls_policy import create_ssl_context
from ..model import now


def read_certificate_fingerprint(server: str, timeout: float = 15) -> dict:
    parsed = urlsplit(server if "://" in server else "https://" + server)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("证书读取需要不含凭据的 HTTPS 主机地址")
    with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=timeout) as connection:
        with create_ssl_context().wrap_socket(connection, server_hostname=parsed.hostname) as secure:
            certificate = secure.getpeercert(binary_form=True)
    if not certificate:
        raise ValueError("未取得新主机证书，不能登记主机")
    def fingerprint(algorithm):
        value = hashlib.new(algorithm, certificate).hexdigest().upper()
        return ":".join(value[i:i + 2] for i in range(0, len(value), 2))
    return {"address": parsed.hostname, "sha1": fingerprint("sha1"), "sha256": fingerprint("sha256"), "read_at": now(), "source": "TLS 对端证书（沿主程序口径不校验证书链）"}
