"""Per-host read-only sessions and reusable, password-free preflight results."""
from __future__ import annotations

import socket
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass, field as data_field
from typing import Any, Callable

from vstacklens.collection import tls_policy
from vstacklens.deep.host_preflight import field, host_key, host_name, management_ips, match_credentials, read_log_settings


STATUS_LABELS = {
    "success": "成功", "invalid_credentials": "用户名或密码错误", "lockdown": "主机处于锁定模式",
    "connection_failed": "443 端口连不上", "dns_failed": "主机名解析失败", "management_ip": "已改用管理 IP",
    "no_credentials": "未填 ESXi 账号", "cancelled": "用户停止", "permission_denied": "账号读取权限不足",
    "timeout": "预检超时", "read_error": "主机预检失败",
    "memory_limit_exceeded": "本次采集停止", "cpu_limit_exceeded": "本次采集停止", "budget_exceeded": "本次采集停止",
}


def classify_preflight_error(exc: Exception, lockdown: str | None = None) -> str:
    name = type(exc).__name__.casefold()
    if isinstance(exc, socket.gaierror):
        return "dns_failed"
    if "invalidlogin" in name:
        return "invalid_credentials"
    if "nopermission" in name or "restricted" in name or "lockdown" in name:
        return "lockdown" if lockdown and lockdown != "lockdownDisabled" or "lockdown" in name else "permission_denied"
    if isinstance(exc, (OSError, ConnectionError, TimeoutError)):
        return "connection_failed"
    return "read_error"


@dataclass(repr=False)
class HostSession:
    service: Any
    content: Any
    endpoint: str
    credential: Any = data_field(repr=False)


class EsxiSessionPool:
    def __init__(self, hosts: list[Any], credentials: list[Any], *, connector=None, disconnect=None,
                 timeout_seconds: float = 15, cancelled: Callable[[], bool] = lambda: False, vcenter_limiter=None,
                 stop_reason: Callable[[], str | None] = lambda: None):
        from pyVim.connect import SmartConnect, Disconnect
        self.hosts = hosts
        self.credentials = match_credentials(hosts, credentials)
        self.connector = connector or SmartConnect
        self.disconnect = disconnect or Disconnect
        self.timeout_seconds = timeout_seconds
        self.cancelled = cancelled
        self.stop_reason = stop_reason
        self.sessions: dict[str, HostSession] = {}
        self.results: dict[str, dict] = {}
        self.started: dict[str, float] = {}
        self.abandoned: set[str] = set()
        self.lock = threading.Lock()
        self.closed = False
        self.vcenter_limiter = vcenter_limiter

    def _result(self, host, status, **metadata):
        key = host_key(host)
        display = key if status in {"cancelled", "memory_limit_exceeded", "cpu_limit_exceeded", "budget_exceeded"} else host_name(host)
        return {"host_id": key, "host": display, "status": status,
                "label": STATUS_LABELS[status], "success": status in {"success", "management_ip"}, **metadata}

    def _stop(self):
        return "cancelled" if self.closed or self.cancelled() else self.stop_reason()

    def _check(self, host):
        key = host_key(host)
        credential = self.credentials.get(key)
        with self.lock:
            self.started[key] = time.monotonic()
        if reason := self._stop():
            return self._result(host, reason)
        if credential is None:
            return self._result(host, "no_credentials")
        def metadata():
            return read_log_settings(host), management_ips(host)
        settings, addresses = self.vcenter_limiter.call(metadata, stop=self._stop) if self.vcenter_limiter else metadata()
        endpoints = list(dict.fromkeys([credential.host, *addresses]))
        deadline = self.started[key] + self.timeout_seconds
        last_status = "read_error"
        for index, endpoint in enumerate(endpoints):
            if index and last_status not in {"dns_failed", "connection_failed"}:
                break
            remaining = deadline - time.monotonic()
            if self.closed or key in self.abandoned:
                return self._result(host, "timeout")
            if remaining <= 0:
                return self._result(host, "timeout", **settings)
            if reason := self._stop():
                return self._result(host, reason, **settings)
            service = None
            try:
                service = self.connector(
                    host=endpoint, user=credential.username, pwd=credential.password, port=credential.port,
                    sslContext=tls_policy.create_ssl_context(), httpConnectionTimeout=remaining,
                )
                if reason := self._stop():
                    self.disconnect(service)
                    return self._result(host, reason, **settings)
                content = service.RetrieveContent()
                if reason := self._stop():
                    self.disconnect(service)
                    return self._result(host, reason, **settings)
                if settings.get("settings_status") == "unavailable":
                    view = None
                    try:
                        from pyVmomi import vim
                        view = content.viewManager.CreateContainerView(content.rootFolder, [vim.HostSystem], True)
                        native_hosts = list(view.view or [])
                        if native_hosts:
                            settings = read_log_settings(native_hosts[0])
                    except Exception:
                        pass
                    finally:
                        if view is not None:
                            try:
                                view.Destroy()
                            except Exception:
                                pass
                metadata = {**settings, "endpoint": endpoint,
                            "esxi_version": str(field(field(content, "about"), "version", "") or ""),
                            "used_management_ip": bool(index)}
                from vstacklens.deep.collection_progress import probe_line_counts
                metadata["line_counts"] = probe_line_counts(
                    field(content, "diagnosticManager"),
                    cancelled=lambda: bool(self._stop()) or time.monotonic() >= deadline,
                )
                with self.lock:
                    late = key in self.abandoned or self.closed
                    if not late:
                        self.sessions[key] = HostSession(service, content, endpoint, credential)
                if late:
                    self.disconnect(service)
                    return self._result(host, "timeout")
                return self._result(host, "management_ip" if index else "success", **metadata)
            except Exception as exc:
                last_status = classify_preflight_error(exc, settings.get("lockdown_mode"))
                if service is not None:
                    try:
                        self.disconnect(service)
                    except Exception:
                        pass
        return self._result(host, last_status, **settings)

    def precheck(self, *, max_workers: int = 8, progress: Callable[[dict], None] | None = None) -> list[dict]:
        executor = ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(self.hosts) or 1)))
        pending = {executor.submit(self._check, host): host for host in self.hosts}
        try:
            while pending:
                completed, _ = wait(pending, timeout=0.05, return_when=FIRST_COMPLETED)
                reason = self._stop()
                for future in list(pending):
                    host, key = pending[future], host_key(pending[future])
                    expired = key in self.started and time.monotonic() - self.started[key] >= self.timeout_seconds
                    if future not in completed and not expired and not reason:
                        continue
                    if future in completed:
                        try:
                            result = future.result()
                        except Exception:
                            result = self._result(host, reason or "read_error")
                    else:
                        with self.lock:
                            self.abandoned.add(key)
                        future.cancel()
                        result = self._result(host, reason or "timeout")
                    self.results[key] = result
                    del pending[future]
                    if progress:
                        progress({"phase": "preflight", "completed": len(self.results), "total": len(self.hosts), **result})
        finally:
            executor.shutdown(wait=False, cancel_futures=True)
        return [self.results[host_key(host)] for host in self.hosts]

    def close(self):
        with self.lock:
            self.closed = True
            sessions = list(self.sessions.values())
            self.sessions.clear()
        for session in sessions:
            try:
                self.disconnect(session.service)
            except Exception:
                pass
        self.credentials.clear()


def preflight_hosts(hosts: list[Any], credentials: list[Any], *, max_workers=8, timeout_seconds=15,
                    progress=None, cancelled=lambda: False, connector=None, disconnect=None) -> list[dict]:
    """Reusable public entry: managed-host inventory in, password-free results out."""
    pool = EsxiSessionPool(hosts, credentials, connector=connector, disconnect=disconnect,
                           timeout_seconds=timeout_seconds, cancelled=cancelled)
    try:
        return pool.precheck(max_workers=max_workers, progress=progress)
    finally:
        pool.close()
