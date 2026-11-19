"""Bounded retries and one identity-checked session renewal for standard SOAP reads."""
from __future__ import annotations

import http.client
import logging
import re
import socket
from time import monotonic, sleep

from pyVmomi import vim

from vstacklens.collection.property_snapshot import SnapshotCancelledError


class CollectionSessionLost(RuntimeError):
    """The original vCenter session cannot safely be used for further collection."""


def transient_error(error, status=None):
    if status == 503:
        return True
    checked = set()
    while isinstance(error, BaseException) and id(error) not in checked:
        if isinstance(error, (TimeoutError, ConnectionError, socket.gaierror)) or getattr(error, "code", None) == 503:
            return True
        if isinstance(error, http.client.HTTPException) and re.match(r"^503(?:\D|$)", str(error)):
            return True
        checked.add(id(error))
        error = error.__cause__ or error.__context__
    return False


def wait_for_retry(attempt, cancelled):
    deadline = monotonic() + min(2.0, 0.25 * 2 ** (attempt - 1))
    while True:
        if cancelled():
            raise SnapshotCancelledError("SOAP 重试已取消")
        remaining = deadline - monotonic()
        if remaining <= 0:
            return
        sleep(min(remaining, 0.05))


class SoapReadRecovery:
    def __init__(self, stub, retries, cancelled, metrics, relogin=None):
        self.stub = stub
        self.retries = retries
        self.cancelled = cancelled
        self.metrics = metrics
        self.relogin = relogin
        self.original = stub.InvokeMethod
        self.attempted_relogin = False
        self.error = None
        stub.InvokeMethod = self.invoke

    @property
    def generation(self):
        return self.metrics.data["soap_relogins"]

    def detach(self):
        self.stub.InvokeMethod = self.original

    def check(self):
        if self.error is not None:
            raise self.error

    def _fail_session(self, detail, cause):
        self.error = CollectionSessionLost(detail)
        counts = self.metrics.data
        counts["soap_session_failure"] = detail
        logging.getLogger(__name__).warning(
            "%s SOAP 重试 %d 次，重新登录尝试 %d 次，成功 %d 次。",
            detail, counts["soap_retries"], counts["soap_relogin_attempts"], counts["soap_relogins"],
        )
        raise self.error from cause

    def _renew_session(self, error):
        if self.attempted_relogin:
            self._fail_session("vCenter 会话再次失效，已停止采集。", error)
        self.attempted_relogin = True
        self.metrics.data["soap_relogin_attempts"] += 1
        try:
            self.relogin()
        except SnapshotCancelledError:
            raise
        except Exception as exc:
            self._fail_session(f"vCenter 重新登录失败，已停止采集（{type(exc).__name__}）。", exc)
        self.metrics.data["soap_relogins"] += 1

    def invoke(self, mo, info, args, outerStub=None):
        self.check()
        name = str(getattr(info, "wsdlName", None) or getattr(info, "name", ""))
        if name in {"DestroyView", "DestroyCollector", "CancelRetrievePropertiesEx", "Logout", "Destroy"}:
            return self.original(mo, info, args, outerStub=outerStub)
        replayable = name.startswith(("Get", "Query", "Retrieve", "Fetch", "List"))
        attempt = 0
        while True:
            if self.cancelled():
                raise SnapshotCancelledError("SOAP 读取已取消")
            try:
                result = self.original(mo, info, args, outerStub=outerStub)
                status = result[0] if outerStub is not None and isinstance(result, tuple) else None
                error = result[1] if status not in (None, 200) else None
                raised = False
            except Exception as exc:
                error, status, raised = exc, None, True
            if error is not None and type(error).__name__.rsplit(".", 1)[-1] == "NotAuthenticated" and self.relogin is not None:
                self._renew_session(error)
                # Views belong to the session that created them. The
                # inventory reader reopens the view before reading it again.
                if (replayable and not isinstance(mo, vim.view.View)) or name in {"CreateContainerView", "CreateCollectorForEvents"}:
                    continue
            elif replayable and transient_error(error, status) and attempt < self.retries:
                attempt += 1
                wait_for_retry(attempt, self.cancelled)
                self.metrics.data["soap_retries"] += 1
                continue
            if raised:
                raise error
            return result
