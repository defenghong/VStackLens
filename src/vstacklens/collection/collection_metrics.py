"""Per-run timing and transport counts for standard inventory collection."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import UTC, datetime
from time import perf_counter

STAGES = (
    "connection", "inventory", "cluster", "host", "storage", "portgroups", "vm",
    "performance", "alarms", "permissions", "tasks_events", "certificates", "storage_policy", "vsan", "license", "appliance",
)
_NO_OVERRIDE = object()


class CollectionMetrics:
    def __init__(self):
        self.data = {
            "stages": {
                stage: {
                    "started_at": None, "finished_at": None, "elapsed_seconds": 0.0, "object_count": 0,
                    "soap_calls": 0, "rest_calls": 0, "query_perf_calls": 0,
                }
                for stage in STAGES
            },
            "property_snapshot": None,
            "soap_retries": 0,
            "soap_relogin_attempts": 0,
            "soap_relogins": 0,
            "soap_scope": "统计登录后受观察的 SOAP 传输，SDK 登录及版本协商内部请求另计连接尝试。",
        }
        self._active = None
        self._tick = 0.0
        self._adapters = {}

    @contextmanager
    def phase(self, name, object_count=0):
        previous = self._active
        started = perf_counter()
        if previous is not None:
            previous["elapsed_seconds"] += started - self._tick
        current = self.data["stages"][name]
        if current["started_at"] is None:
            current["started_at"] = datetime.now(UTC).isoformat()
        current["object_count"] += object_count
        self._active, self._tick = current, started
        try:
            yield
        finally:
            ended = perf_counter()
            current["elapsed_seconds"] += ended - self._tick
            current["finished_at"] = datetime.now(UTC).isoformat()
            self._active, self._tick = previous, ended

    def measure(self, name, fn, *args, object_count=0, **kwargs):
        with self.phase(name, object_count):
            return fn(*args, **kwargs)

    def count(self, key, amount=1):
        if self._active is not None:
            self._active[key] = self._active.get(key, 0) + amount

    def attach(self, stub):
        from pyVmomi.SoapAdapter import SoapStubAdapter

        if not isinstance(stub, SoapStubAdapter) or id(stub) in self._adapters:
            return
        original = stub.InvokeMethod
        override = vars(stub).get("InvokeMethod", _NO_OVERRIDE)

        def invoke(*args, **kwargs):
            self.count("soap_calls")
            return original(*args, **kwargs)

        stub.InvokeMethod = invoke
        self._adapters[id(stub)] = (stub, override)

    def detach_all(self):
        for stub, override in self._adapters.values():
            if override is _NO_OVERRIDE:
                del stub.InvokeMethod
            else:
                stub.InvokeMethod = override
        self._adapters.clear()
