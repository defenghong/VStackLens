from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.log_periods import COMPLETE
from test_deep_completeness import sample_dataset, log_record


def test_short_complete_current_file_is_complete_without_retention_finding():
    dataset = sample_dataset()
    dataset.records = [log_record(dataset, "vmkernel", ["2026-11-05T00:00:00Z INFO ordinary"],
                                 read_complete=True, pagination_complete=True, log_status="ok",
                                 scanned_line_count=1, total_line_count=1, source_route="direct",
                                 logger_rotation={"vmkernel": {"size_kib": 10240, "rotate_count": 8}},
                                 remote_log_servers=["udp://192.0.2.120:514"])]
    result = DeepAnalyzer().analyze(dataset)
    row = next(row for row in result.report.log_collection_periods if row["category"] == "vmkernel")
    assert row["read_complete"] and row["status"] == COMPLETE
    assert "192.0.2.120" in row["reason"] and "10MiB" in row["reason"]
    assert "14天" not in row["reason"] and "14 天" not in row["reason"]
    assert not any("日志保留" in finding.title for finding in result.findings)
    assert result.report.log_collection_summary["direct_host_count"] == 1
    assert len([row for row in result.report.data_completeness if row.get("category") == "vsan"]) == 1


def test_unread_or_stopped_logs_are_insufficient_with_specific_reason():
    dataset = sample_dataset()
    dataset.records = [log_record(dataset, "hostd", [], log_status="cancelled", stop_reason="cancelled",
                                 read_complete=False, source_route="direct")]
    dataset.collection_log.append({"action": "logs.history", "status": "cancelled"})
    report = DeepAnalyzer().analyze(dataset).report
    hostd = next(row for row in report.log_collection_periods if row["category"] == "hostd")
    assert hostd["status"] == "资料不足" and "用户停止" in hostd["reason"]
    assert hostd["actual_start"] == "时间无法判定"
