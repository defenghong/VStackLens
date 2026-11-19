from datetime import datetime, timedelta

from test_deep_historical_attention import raw_event
from test_deep_knowledge_rules import END, HOST, fixture_dataset
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.occurrence_counts import merge_window_counts, window_counts
from vstacklens.deep.customer_text import count_window_text
from vstacklens.reports.deep_view import build_deep_view


def test_reboot_customer_copy_separates_recent_and_earlier_counts_used_for_grade():
    dataset = fixture_dataset()
    dataset.raw_events = [
        raw_event(END - timedelta(days=days), index, "esx.audit.host.poweroff.reason.unavailable", "", HOST)
        for index, days in enumerate((1, 10), 1)
    ]
    analysis = DeepAnalyzer().analyze(dataset)
    [finding] = [row for row in analysis.report.findings if row.rule_id == "knowledge.host-008"]
    assert finding.display_priority == "P3" and finding.occurrences[0].count == 2
    assert "最近 7 天内 1 次" in finding.fact and "另 1 次在更早" in finding.fact
    assert (END - timedelta(days=10)).strftime("%Y-%m-%d") in finding.fact
    [card] = [row for row in build_deep_view(analysis, dataset)["findings"] if row["key"] == finding.rule_id]
    assert "最近 7 天内 1 次" in card["object_records"][0][1]


def test_seven_day_boundary_is_inclusive_across_timezones():
    end = datetime.fromisoformat("2026-11-09T08:00:00+08:00")
    exact = end - timedelta(days=7)
    counts = window_counts([exact, exact - timedelta(microseconds=1)], end)
    assert counts["count"] == counts["older_count"] == 1
    assert counts["start"].endswith("+00:00")
    assert merge_window_counts([counts], total=2) == counts


def test_window_merging_rejects_missing_or_mismatched_evidence():
    window = window_counts([END], END)
    assert merge_window_counts([window, {}], total=1) == {}
    assert merge_window_counts([window, window_counts([END], END + timedelta(seconds=1))], total=2) == {}
    assert merge_window_counts([window], total=2) == {}


def test_no_recent_occurrences_use_all_before_wording_and_known_dates():
    counts = window_counts([END - timedelta(days=8), END - timedelta(days=15)], END)
    text = count_window_text(counts)
    assert text == "均在最近 7 天之前（2026-10-23、2026-10-30）"
    assert "0 次" not in text and "其中" not in text and "另" not in text
    many = window_counts([END - timedelta(days=days) for days in (8, 10, 15)], END)
    assert "2026-10-23 至 2026-10-30" in count_window_text(many)


def test_all_older_reboots_stay_ungraded_and_customer_copy_has_no_zero_clause():
    dataset = fixture_dataset()
    dataset.raw_events = [
        raw_event(END - timedelta(days=days), index, "esx.audit.host.poweroff.reason.unavailable", "", HOST)
        for index, days in enumerate((8, 15), 1)
    ]
    analysis = DeepAnalyzer().analyze(dataset)
    [finding] = [row for row in analysis.report.historical_attention if row.rule_id == "knowledge.host-008"]
    assert finding.display_priority is None and finding.occurrences[0].count == 2
    assert "共 2 次" in finding.fact and "均在最近 7 天之前" in finding.fact and "0 次" not in finding.fact
    [card] = [row for row in build_deep_view(analysis, dataset)["historical_attention"] if row["key"] == finding.rule_id]
    assert "均在最近 7 天之前" in card["object_records"][0][1]
