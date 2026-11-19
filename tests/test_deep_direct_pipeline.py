import json
from types import SimpleNamespace as NS

from vstacklens.deep.connection import EsxiHostConnectionInfo
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from test_deep_engine_repair import isolated_collector
from test_deep_history_recovery import SoapHistory


def test_public_collect_uses_real_new_router_and_streaming_with_fake_services(isolated_collector, monkeypatch):
    from pyVmomi import vim
    from pyVim import connect
    from vstacklens.deep.https_logs import LOG_PATHS
    import vstacklens.deep.host_logs as module
    collector, content = isolated_collector
    host = NS(name="fixture-host", _moId="fixture-host-ref", config=NS(uuid="fixture-host-uuid"),
              configManager=NS(advancedOption=NS(QueryOptions=lambda **kwargs: [])))
    collector.host_log_credentials = [EsxiHostConnectionInfo("fixture-host", "fixture-host", "fake-host-user", "fake-host-private")]
    collector._view = lambda context, kind: [host] if kind is vim.HostSystem else []
    collector._collect_historical_logs = PyVmomiDeepCollector._collect_historical_logs.__get__(collector)
    collector._bounded_events = PyVmomiDeepCollector._bounded_events.__get__(collector)
    content.eventManager = NS(CreateCollectorForEvents=SoapHistory(library_every=5).create)
    content.taskManager = NS(CreateCollectorForTasks=SoapHistory(task=True).create)
    progress = []
    collector.progress_callback = progress.append
    collector._resource_snapshot = lambda include_network=True: {
        "status": "ok", "rss_bytes": 1024, "cpu_user_sec": 0, "cpu_system_sec": 0,
        "read_bytes": 0, "write_bytes": 0, "network_sent_bytes": 0, "network_recv_bytes": 0,
    }
    class Manager:
        def __init__(self, direct): self.direct = direct
        def QueryDescriptions(self, host=None):
            if not self.direct:
                assert host is None, "successful direct host must never be read via vCenter"
            keys = ["vmkernel", "fdm", "hostd", "vpxa"] if self.direct else ["vpxd"]
            return [NS(key=key, fileName=f"/var/log/{key}.log") for key in keys]
        def BrowseDiagnosticLog(self, key, start, lines):
            values = ["2026-11-06T00:00:00Z INFO first", "2026-11-06T01:00:00Z INFO last"]
            if start == 2147483647:
                return NS(lineStart=2, lineEnd=2, lineText=values[-1:])
            offset = max(0, start - 1)
            selected = values[offset:offset + lines]
            return NS(lineStart=offset + 1, lineEnd=offset + len(selected), lineText=selected)
    content.diagnosticManager = Manager(False)
    direct_content = NS(diagnosticManager=Manager(True), about=NS(version="8.0.3"))
    monkeypatch.setattr(connect, "SmartConnect", lambda **kwargs: NS(
        RetrieveContent=lambda: direct_content if kwargs["host"] == "fixture-host" else content))
    monkeypatch.setattr(module, "read_https_log", lambda endpoint, port, credential, category, **kwargs: {
        "status": "empty", "read_complete": True, "source_path": LOG_PATHS[category], "scanned_line_count": 0,
    })
    dataset = collector.collect(policy=DeepCollectionPolicy())
    logs = [record for record in dataset.records if record.kind == "log" and record.entity.display_ref == "fixture-host"]
    assert len(logs) == 7
    assert all(record.metadata["source_route"] == "direct" for record in logs)
    assert all(record.metadata["read_complete"] for record in logs)
    assert "fake-host-private" not in dataset.model_dump_json()
    for phase in (
        "connection", "inventory.hosts", "vm.snapshot", "event.history", "task.history",
        "preflight", "logs.vcenter", "logs.host", "performance.daily",
    ):
        events = [event for event in progress if event["phase"] == phase]
        assert events[0]["state"] == "started"
        assert events[-1]["state"] == "finished"
        assert all({"label", "completed", "total", "detail"} <= event.keys() for event in events)
    history = next(item for item in progress if item["phase"] == "event.history" and item["state"] == "finished")
    assert history["completed"] == 45 and history["oldest_utc"]
    host_log = next(item for item in progress if item["phase"] == "logs.host" and item["state"] == "finished")
    assert host_log["host_index"] == host_log["total_hosts"] == 1
    assert host_log["host_read_bytes"] > 0 and host_log["source_route"] == "direct"
    assert "fake-host-private" not in json.dumps(progress)
