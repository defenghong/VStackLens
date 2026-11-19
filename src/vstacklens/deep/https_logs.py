"""ESXi HTTPS fallback: fixed log paths, streaming, and no redirects."""
from __future__ import annotations

import base64
import codecs
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from vstacklens.collection import tls_policy
from vstacklens.deep.log_stream import LogStream


LOG_PATHS = {"vobd": "/host/vobd.log", "syslog": "/host/syslog.log", "vmkwarning": "/host/vmkwarning.log"}


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


def read_https_log(endpoint, port, credential, category, *, stop=lambda: None, shared_seen=None, opener=None, progress=None, knowledge=None):
    if category not in LOG_PATHS:
        raise ValueError("HTTPS log category is not in the fixed allowlist")
    host = f"[{endpoint}]" if ":" in endpoint and not endpoint.startswith("[") else endpoint
    url = f"https://{host}:{int(port)}{LOG_PATHS[category]}"
    assert urlsplit(url).path in LOG_PATHS.values()
    client = opener or build_opener(ProxyHandler({}), HTTPSHandler(context=tls_policy.create_ssl_context()), NoRedirect())
    token = base64.b64encode(f"{credential.username}:{credential.password}".encode()).decode("ascii")
    request = Request(url, headers={"Authorization": f"Basic {token}"}, method="GET")
    selection = LogStream(shared_seen, knowledge=knowledge, category=category)
    complete, reason, read_bytes, pending, number = False, None, 0, "", 0
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    try:
        reason = stop()
        if not reason:
            with client.open(request, timeout=15) as response:
                if getattr(response, "status", 200) != 200:
                    raise HTTPError(url, response.status, "log unavailable", response.headers, None)
                while True:
                    reason = stop()
                    if reason:
                        break
                    chunk = response.read(65536)
                    read_bytes += len(chunk)
                    pending += decoder.decode(chunk, final=not chunk)
                    while "\n" in pending:
                        line, pending = pending.split("\n", 1)
                        number += 1
                        selection.feed(line, number)
                    if progress:
                        progress({"read_bytes": read_bytes, "read_lines": number})
                    if not chunk:
                        if pending:
                            number += 1
                            selection.feed(pending, number)
                        complete = True
                        break
    except HTTPError as exc:
        reason = "permission_denied" if exc.code in {401, 403} else "file_unavailable" if exc.code == 404 else "redirect_refused" if 300 <= exc.code < 400 else "read_error"
    except Exception as exc:
        from vstacklens.deep.logs import classify_log_fault
        reason = classify_log_fault(exc)
    return {**selection.finish(), "source_bytes_read": read_bytes, "byte_count_basis": "https_body_bytes",
            "status": "ok" if complete and number else "empty" if complete else "partial" if number else reason,
            "read_complete": complete, "pagination_complete": complete, "stop_reason": reason,
            "reason": reason, "total_line_count": number if complete else None, "truncated": not complete,
            "source_path": LOG_PATHS[category]}
