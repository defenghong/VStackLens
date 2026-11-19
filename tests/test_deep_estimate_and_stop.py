from vstacklens.deep.collection_progress import CollectionProgress, ProgressSteps, estimate_collection
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector


def test_default_has_no_time_limit_and_explicit_budget_still_stops():
    collector = PyVmomiDeepCollector("fixture", "user", "secret")
    sample = {"status": "ok", "rss_bytes": 1024, "cpu_percent_of_machine": 1}
    assert DeepCollectionPolicy().budget_seconds is None
    assert collector._resource_guard_status(9000, sample, DeepCollectionPolicy()) is None
    assert collector._resource_guard_status(30, sample, DeepCollectionPolicy(budget_seconds=20)) == "budget_exceeded"
    assert collector._resource_guard_status(9000, sample, DeepCollectionPolicy(), cancelled=True) == "cancelled"


def test_preflight_estimate_uses_line_counts_and_parallel_limits():
    hosts = [{"success": True, "line_counts": {key: 120000 for key in ("vmkernel", "ha", "hostd", "vpxa")}}] * 8
    parallel = estimate_collection(hosts, vm_count=134, direct_limit=8)
    serial = estimate_collection(hosts, vm_count=134, direct_limit=1)
    assert 40 < parallel["estimated_seconds"] < 150
    assert serial["estimated_seconds"] > parallel["estimated_seconds"]
    assert parallel["measured_line_count"] == 8 * 4 * 120000


def test_first_file_corrects_speed_and_progress_preserves_completed_hosts():
    clock = {"now": 0}
    events = []
    tracker = CollectionProgress(2, estimate_collection([{"success": True}] * 2), events.append,
                                 clock=lambda: clock["now"])
    clock["now"] = 2
    tracker.update({"kind": "file_finished", "host_id": "a", "source_route": "direct",
                    "read_lines": 12000, "read_seconds": 2})
    result = tracker.update({"kind": "host_finished", "host_id": "a", "host_complete": True})
    assert result["completed_hosts"] == 1 and result["total_hosts"] == 2
    assert result["estimate"]["corrected_after_first_file"]
    assert result["estimate"]["first_file_rows_per_second"] == 6000


def test_long_steps_report_latest_counters_without_waiting():
    clock = {"now": 0}
    events = []
    progress = ProgressSteps(events.append, clock=lambda: clock["now"])
    with progress.stage("event.history"):
        progress.update("event.history", completed=1200, detail="已读取 1200 条事件")
        with progress.stage("logs.host", key="one", total=7):
            progress.update("logs.host", key="one", completed=2, detail="已读 4.00 MiB")
            clock["now"] = 29
            progress.heartbeat()
    heartbeats = [event for event in events if event["state"] == "heartbeat"]
    assert [(event["phase"], event["completed"]) for event in heartbeats] == [("event.history", 1200), ("logs.host", 2)]
    assert [event["detail"] for event in heartbeats] == ["已读取 1200 条事件", "已读 4.00 MiB"]
    assert all(event["elapsed_seconds"] == 29 for event in heartbeats)


def test_desktop_progress_uses_stage_label_and_counters():
    from types import SimpleNamespace as NS
    from vstacklens.desktop.november_deep import NovemberDeepMixin

    labels, ranges, values = [], [], []
    desktop = NS(_deep_phase_label=NS(setText=labels.append), _deep_host_progress_row=lambda _event: None,
                 _deep_progress=NS(setRange=lambda *args: ranges.append(args), setValue=values.append))
    NovemberDeepMixin._deep_progress_changed(desktop, {
        "phase": "analysis", "label": "分析与生成报告", "state": "heartbeat",
        "completed": 1, "total": 3, "detail": "正在分析 100 条资料", "elapsed_seconds": 25,
    })
    assert labels == ["分析与生成报告 1/3 · 正在分析 100 条资料，已用时 25 秒"]
    assert ranges == [(0, 3)] and values == [1]


def test_desktop_stop_after_collect_still_analyzes_and_publishes_partial_report(tmp_path, monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace as NS
    from test_ui_20261104_deep import request
    from vstacklens.application import deep_desktop as module
    from vstacklens.deep.contracts import DeepDataset
    state = {"stop": False}
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    class Collector:
        def collect(self, **kwargs):
            state["stop"] = True
            return dataset
    monkeypatch.setattr(module, "PyVmomiDeepCollector", lambda *args, **kwargs: Collector())
    monkeypatch.setattr(module, "load_configured_model", lambda **kwargs: (None, "not_enabled"))
    captured = []
    class Service:
        def _analyze_dataset_object(self, value, folder, **kwargs):
            captured.append(value)
            folder.mkdir(parents=True)
            html = folder / "index.html"
            html.write_text("partial offline report", encoding="utf-8")
            return NS(html_path=html, docx_path=None,
                      analysis=NS(rule_results=[], report=NS(findings=[])))
    result = module.collect_structured(request(tmp_path), service=Service(), cancel_requested=lambda: state["stop"])
    assert captured and captured[0].records
    assert result["state"] == "部分完成" and result["stopped_by_user"]
    assert result["projection"]["formats"]["HTML"].is_file()
