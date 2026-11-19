from pathlib import Path

from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepEntity, DeepSource, DeepWindow


def sample_dataset():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.records = []
    dataset.manifest.parent_dataset_ids = []
    dataset.manifest.scope = {"hosts": 1}
    dataset.manifest.time_windows["logs"] = {"requested_days": 14}
    return dataset


def log_record(dataset, category, lines, **metadata):
    return DatasetRecord(
        record_id=category, dataset_id=dataset.dataset_id, kind="log",
        entity=DeepEntity(type="HostSystem", stable_id="host-fixture", display_ref="人工测试主机"),
        collected_at_utc="2026-11-05T00:00:00Z", source=DeepSource(api="fixture-log"),
        selector={"category": category},
        window=DeepWindow(start="2026-10-22T00:00:00Z", end="2026-11-05T00:00:00Z"),
        value={"lines": lines}, metadata=metadata,
    )


def test_completeness_is_shared_by_report_and_diagnostics_and_never_fakes_log_time():
    dataset = sample_dataset()
    dataset.records = [log_record(dataset, "hostd", ["untimed warning continuation"],
                                 log_status="partial", time_unknown_line_count=1)]
    result = DeepAnalyzer().analyze(dataset)
    assert result.report.data_completeness == result.diagnostic.data_completeness
    row = next(item for item in result.report.data_completeness if item["data_type"] == "hostd 日志")
    assert row["status"] == "资料不足"
    assert row["actual_start"] == "时间无法判定"
    assert "时间无法判定" in row["reason"]
    assert row["duration_seconds"] is None
    history = next(item for item in result.report.data_completeness if item["data_type"] == "历史巡检")
    assert history["status"] == "资料不足"
    assert "只有 1 次" in history["reason"]
    assert {item["data_type"] for item in result.report.data_completeness if item["status"] == "不在本次范围"} == {
        "交换机内部日志", "iDRAC/iLO 内部日志", "存储阵列内部日志", "客户机内部日志",
    }


def test_each_host_category_has_actual_range_and_distinct_failure_reason():
    dataset = sample_dataset()
    dataset.records = [
        log_record(dataset, "vmkernel", ["2026-11-04T23:00:00Z warning", "2026-11-04T23:10:00Z error"],
                   log_status="partial", truncated=True, truncation_reasons=["total_size_limit"]),
        log_record(dataset, "vobd", [], log_status="credentials_required"),
        log_record(dataset, "syslog", [], log_status="interface_unavailable"),
    ]
    rows = {row["data_type"]: row for row in DeepAnalyzer().analyze(dataset).report.data_completeness}
    assert rows["vmkernel 日志"]["duration_seconds"] == 600
    assert "总量达到上限" in rows["vmkernel 日志"]["reason"]
    assert "需要 ESXi 账号" in rows["vobd 日志"]["reason"]
    assert "接口未提供" in rows["syslog 日志"]["reason"]
    assert rows["fdm 日志"]["status"] == "资料不足"
    assert "未核实" in rows["fdm 日志"]["reason"]


def test_old_event_count_cannot_be_reported_as_saved_raw_coverage():
    dataset = sample_dataset()
    dataset.collection_log = [
        {"action": "event.history", "record_count": 100000, "degraded": True, "status": "degraded"},
        {"action": "vsan.performance", "status": "unavailable", "reason": "SSLCertVerificationError"},
    ]
    rows = {row["data_type"]: row for row in DeepAnalyzer().analyze(dataset).report.data_completeness}
    assert rows["vCenter 事件"]["status"] == "资料不足"
    assert rows["vCenter 事件"]["saved_event_count"] == 0
    assert rows["vCenter 事件"]["actual_start"] == "时间无法判定"
    assert "原始事件全集" in rows["vCenter 事件"]["reason"]
    assert rows["vSAN 性能"]["status"] == "资料不足"
    assert "证书校验失败" in rows["vSAN 性能"]["reason"]


def test_shared_stop_folds_only_unread_logs_and_keeps_partial_periods():
    dataset = sample_dataset()
    host1 = log_record(dataset, "hostd", [], log_status="memory_limit_exceeded", page_count=0)
    host2 = log_record(dataset, "vpxa", [], log_status="memory_limit_exceeded", page_count=0)
    host2.entity = DeepEntity(type="HostSystem", stable_id="second-host", display_ref="另一台主机")
    appliance = log_record(dataset, "vpxd", [], log_status="memory_limit_exceeded", page_count=0)
    appliance.entity = DeepEntity(type="vCenter", stable_id="fixture-vcenter")
    partial = log_record(dataset, "vmkernel", ["2026-11-04T23:00:00Z warning", "2026-11-04T23:10:00Z error"],
                         log_status="partial", stop_reason="memory_limit_exceeded", page_count=2)
    other = log_record(dataset, "syslog", [], log_status="permission_denied")
    dataset.records = [host1, host2, appliance, partial, other]
    dataset.collection_log.append({"action": "logs.history", "status": "partial", "reason": "memory_limit_exceeded"})

    result = DeepAnalyzer().analyze(dataset)
    coverage = result.report.data_completeness
    folded = [row for row in coverage if row.get("affected_log_count")]
    assert len(folded) == 1 and folded[0]["affected_log_count"] == 3
    assert folded[0]["object"] == "2 台主机、vCenter" and folded[0]["status"] == "资料不足"
    assert "未开始读取" in folded[0]["reason"] and "重新巡检" in folded[0]["reason"]
    vmkernel = next(row for row in coverage if row.get("category") == "vmkernel" and row.get("duration_seconds"))
    assert vmkernel["duration_seconds"] == 600 and "已保留读取到的资料" in vmkernel["reason"]
    assert any("读取权限不足" in row["reason"] for row in coverage if row.get("category") == "syslog")
    assert all("保护线" not in row["reason"] and "memory_limit_exceeded" not in row["reason"] for row in coverage)
    logs = next(item for item in result.diagnostic.collection_log if item["action"] == "logs.history")
    assert logs["reason"] == "memory_limit_exceeded"
    assert len(dataset.records) == 5
