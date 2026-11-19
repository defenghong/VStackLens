import json
import socket
from types import SimpleNamespace as NS

import pytest

from vstacklens.deep.connection import EsxiHostConnectionInfo
from vstacklens.deep.esxi_sessions import preflight_hosts
from vstacklens.deep.host_logs import collect_host_logs
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.logs import normalize_powercli_logs
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector


def test_preflight_management_ip_fallback_has_no_credentials_in_results():
    calls = []
    def connect(**kwargs):
        calls.append(kwargs["host"])
        if kwargs["host"] == "host.invalid":
            raise socket.gaierror("fixture DNS failure")
        assert kwargs["sslContext"].verify_mode == 0
        return NS(RetrieveContent=lambda: NS(about=NS(version="8.0.3")))
    result = preflight_hosts(
        [{"name": "host.invalid", "management_ip": "192.0.2.1"}],
        [EsxiHostConnectionInfo("host.invalid", "host.invalid", "fixture-user", "fixture-private")],
        connector=connect, disconnect=lambda service: None,
    )
    assert calls == ["host.invalid", "192.0.2.1"]
    assert result[0]["status"] == "management_ip" and result[0]["success"]
    assert "fixture-private" not in json.dumps(result) and "fixture-user" not in json.dumps(result)


@pytest.mark.parametrize("exception,lockdown,expected", [
    (type("InvalidLogin", (Exception,), {})(), None, "invalid_credentials"),
    (type("NoPermission", (Exception,), {})(), "lockdownStrict", "lockdown"),
    (ConnectionRefusedError(), None, "connection_failed"),
])
def test_preflight_failures_are_distinct(exception, lockdown, expected):
    result = preflight_hosts(
        [NS(name="host-a", config=NS(lockdownMode=lockdown))],
        [EsxiHostConnectionInfo("host-a", "host-a", "user", "secret")],
        connector=lambda **kwargs: (_ for _ in ()).throw(exception), disconnect=lambda service: None,
    )
    assert result[0]["status"] == expected and not result[0]["success"]


@pytest.mark.parametrize("disconnect_midstream", [False, True])
def test_successful_host_never_uses_vcenter_unless_its_session_disconnects(monkeypatch, disconnect_midstream):
    import vstacklens.deep.host_logs as module
    direct, vc = NS(), NS()
    host = NS(name="host-a", _moId="host-a")
    class Pool:
        def __init__(self, *args, **kwargs):
            self.results = {"host-a": {"host": "host-a", "status": "success", "label": "成功", "success": True}}
            self.sessions = {"host-a": NS(content=NS(diagnosticManager=direct), endpoint="host-a",
                                          credential=NS(port=443))}
        def precheck(self, **kwargs): return list(self.results.values())
        def close(self): pass
    monkeypatch.setattr(module, "EsxiSessionPool", Pool)
    monkeypatch.setattr(module, "read_https_log", lambda *args, **kwargs: {
        "status": "empty", "source_path": "/host/fixture.log", "read_complete": True,
    })
    owner = PyVmomiDeepCollector("fixture", "user", "secret")
    calls = []
    def read(manager, target, entity, categories, dataset_id, collected_at, **kwargs):
        calls.append((manager, target, categories))
        payloads = [{"key": category, "status": "session_expired" if disconnect_midstream and manager is direct
                     and category == "hostd" else "ok", "lines": ["2026-11-06T00:00:00Z WARNING fixture"],
                     "source": "DirectESXi" if manager is direct else "vCenter"} for category in categories]
        return normalize_powercli_logs(dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                                       payloads=payloads), [], []
    owner._read_diagnostic_log_scope = read
    records, _ = collect_host_logs(owner, NS(diagnosticManager=vc), [host], "fixture", "2026-11-06T00:00:00Z",
                                   DeepCollectionPolicy(), [])
    host_records = [record for record in records if record.entity.type == "HostSystem"]
    if disconnect_midstream:
        fallbacks = [record for record in host_records if record.metadata["source_route"] == "midstream_fallback"]
        assert [record.selector["category"] for record in fallbacks] == ["hostd"]
    else:
        assert all(record.metadata["source_route"] == "direct" for record in host_records)
        assert not any(manager is vc and target is host for manager, target, _ in calls)
    assert "secret" not in json.dumps([record.model_dump(mode="json") for record in records])


@pytest.mark.parametrize("status,label", [("invalid_credentials", "用户名或密码错误"),
                                         ("lockdown", "主机处于锁定模式"),
                                         ("connection_failed", "443 端口连不上")])
def test_failed_preflight_routes_only_to_vcenter_with_reason(monkeypatch, status, label):
    import vstacklens.deep.host_logs as module
    class Pool:
        sessions = {}
        results = {"host-a": {"host": "host-a", "status": status, "label": label, "success": False}}
        def __init__(self, *args, **kwargs): pass
        def precheck(self, **kwargs): return list(self.results.values())
        def close(self): pass
    monkeypatch.setattr(module, "EsxiSessionPool", Pool)
    owner = PyVmomiDeepCollector("fixture", "user", "secret")
    def read(manager, host, entity, categories, dataset_id, collected_at, **kwargs):
        assert not kwargs["direct_host_scope"]
        return normalize_powercli_logs(dataset_id=dataset_id, entity=entity, collected_at=collected_at,
                                       payloads=[{"key": category, "status": "empty", "source": "vCenter"}
                                                 for category in categories]), [], []
    owner._read_diagnostic_log_scope = read
    records, _ = collect_host_logs(owner, NS(diagnosticManager=NS()), [NS(name="host-a", _moId="host-a")],
                                   "fixture", "2026-11-06T00:00:00Z", DeepCollectionPolicy(), [])
    assert all(record.metadata["source_route"] == "vcenter" for record in records)
    assert all(record.metadata["fallback_reason"] == label for record in records if record.entity.type == "HostSystem")
