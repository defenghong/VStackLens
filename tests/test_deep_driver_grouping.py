from pathlib import Path
import json

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.log_signals import parse_signal_line
from test_deep_log_signals import driver_dataset


def test_netq_cleanup_is_not_link_state():
    parsed = parse_signal_line("2026-11-05T00:00:00Z NetqueueBal: 4453: vmnic5: Cleaned up a NetQ RSS engine, 0 left")
    assert "link_state" not in parsed
    assert parse_signal_line("2026-11-05T00:00:00Z vmnic5: Link is Down")["link_state"] == "down"


def test_three_ports_on_two_hosts_merge_only_in_the_customer_report():
    dataset = driver_dataset()
    log = next(record for record in dataset.records if record.kind == "log")
    hardware = next(record for record in dataset.records if record.kind == "hardware")
    other_hardware = hardware.model_copy(deep=True)
    other_hardware.entity.stable_id, other_hardware.entity.display_ref = "synthetic-host-b", "人工主机乙"
    other_hardware.record_id += "-b"
    dataset.records.append(other_hardware)
    for nic in ("vmnic4", "vmnic5"):
        other = log.model_copy(deep=True)
        other.entity = other_hardware.entity.model_copy(deep=True)
        other.record_id += f"-b-{nic}"
        other.raw_pointer += f"-b-{nic}"
        other.value["lines"] = [line.replace("vmnic4", nic) for line in other.value["lines"]]
        other.metadata["fixture_kind"] = "synthetic_extension"
        dataset.records.append(other)
    rule = next(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id == "NET-LOG-001")
    result = DeepAnalyzer().analyze(dataset, rules=(rule,))
    assert not result.findings
    [finding] = result.report.historical_attention
    assert finding.display_priority is None
    assert len(finding.entities) == 2 and len(finding.occurrences) == 3
    assert len(finding.evidence) == 3
