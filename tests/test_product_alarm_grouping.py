"""Customer alert grouping preserves the original alert and grading evidence."""
from copy import deepcopy
import hashlib
import json

import pytest

from vstacklens.products.native_alerts import (
    alarm_identity, group_native_alerts, native_alert_display, saved_alarm_grades,
)


def module(alerts):
    return {"product": "avi", "target_name": "AVI Controller",
            "native_alerts": alerts, "checks": []}


def alert(kind, index, *, level="ALERT_LOW", state="ALERT_STATE_ON", **extra):
    return {"uuid": f"alert-{index}", "event_id": kind, "name": f"System-VS-Alert-generated-{index}",
            "obj_name": f"业务对象{index}", "level": level, "state": state,
            "summary": "System-VS-Alert System Alert Triggered", "reason": "threshold_exceeded",
            "timestamp": 1700000000 + index, **extra}


def test_forty_alerts_become_five_readable_groups_without_losing_members():
    kinds = [("ESX_HOST_UNREACHABLE", 2, "ALERT_LOW"),
             ("SE_REBOOTED", 2, "ALERT_HIGH"), ("SE_DOWN", 2, "ALERT_HIGH"),
             ("VIP_DOWN", 17, "ALERT_LOW"), ("VS_DOWN", 17, "ALERT_LOW")]
    records = []
    for kind, count, level in kinds:
        start = len(records)
        records.extend(alert(kind, start + i, level=level) for i in range(count))
    value = module(records)
    original = deepcopy(value)
    groups = group_native_alerts(value)
    assert len(groups) == 5
    assert [group["count"] for group in groups] == [2, 2, 2, 17, 17]
    assert [group["type"] for group in groups] == [
        "主机连接异常", "服务引擎重启", "服务引擎不可用", "虚拟地址不可用", "虚拟服务不可用"]
    assert [group["severity"] for group in groups] == ["低", "高", "高", "低", "低"]
    assert sorted(index for group in groups for index in group["ordinals"]) == list(range(40))
    for group in groups:
        objects = group["object"].splitlines()
        assert objects == list(dict.fromkeys(records[index]["obj_name"] for index in group["ordinals"]))
        assert "System-" not in group["type"] + group["description"]
        assert "threshold_exceeded" not in group["description"]
    assert value == original


def test_readable_device_chinese_name_and_description_take_precedence():
    value = alert("SE_DOWN", 1, event_type_display_name="业务服务引擎连接提醒",
                  description="AVI Controller 无法联系服务引擎，请检查管理连接。")
    result = native_alert_display(module([]), value)
    assert result["type"] == "业务服务引擎连接提醒"
    assert result["description"] == value["description"]


@pytest.mark.parametrize("field", ["description", "summary", "reason", "message"])
def test_each_readable_description_field_is_used(field):
    value = alert("VS_DOWN", 1)
    value[field] = "客户配置的虚拟服务当前不可用，请在虚拟服务页面核对。"
    result = native_alert_display(module([]), value)
    assert result["description"] == value[field]


def test_english_instance_text_and_internal_field_names_use_chinese_fallbacks():
    value = alert("SE_DOWN", 1, event_type_display_name="Very Long System Event Type",
                  description="Controller service_states 返回 UNKNOWN")
    result = native_alert_display(module([]), value)
    assert result["type"] == "服务引擎不可用"
    assert "service_states" not in result["description"] and "UNKNOWN" not in result["description"]
    assert "Service Engine" in result["description"]


@pytest.mark.parametrize("name,kind,category", [
    ("System-SE-Alert-generated", "SOME_NEW_EVENT", "服务引擎告警"),
    ("System-VS-Alert-generated", "SOME_NEW_EVENT", "虚拟服务告警"),
    ("System-CC-Alert-generated", "SOME_NEW_EVENT", "云接入告警"),
    ("opaque-generated-instance", "SOME_NEW_EVENT", "设备运行提醒"),
])
def test_unknown_identifiers_use_safe_categories_and_a_specific_management_page(name, kind, category):
    result = native_alert_display(module([]), alert(kind, 1, name=name))
    assert result["type"] == category
    assert "页面" in result["description"] and "核对" in result["description"]
    assert kind not in str(result) and name not in result["type"]


@pytest.mark.parametrize("level,expected", [
    ("ALERT_CRITICAL", "严重"), ("ALERT_HIGH", "高"), ("ALERT_MEDIUM", "中"),
    ("ALERT_LOW", "低"), ("WARNING", "警告"), ("ALERT_INFO", "提示"),
    ("RED", "严重"), ("YELLOW", "警告"), (None, "级别未提供"), ("FUTURE_LEVEL", "级别未识别"),
])
def test_device_severity_is_mapped_without_changing_the_original_level(level, expected):
    value = module([alert("VS_DOWN", 1, level=level)])
    group, = group_native_alerts(value)
    assert group["severity"] == expected
    assert value["native_alerts"][0]["level"] == level


def test_same_type_with_different_device_levels_and_lifecycles_stays_separate():
    records = [
        alert("SE_DOWN", 0, level="ALERT_HIGH"),
        alert("SE_DOWN", 1, level="ALERT_LOW"),
        alert("SE_DOWN", 2, level="ALERT_HIGH", state="ALERT_STATE_OFF"),
        alert("SE_DOWN", 3, level="ALERT_HIGH", state="ALERT_STATE_DISMISSED"),
        alert("SE_DOWN", 4, level="ALERT_HIGH", state="FUTURE_STATE"),
    ]
    groups = group_native_alerts(module(records))
    assert len(groups) == 5
    assert [group["lifecycle"] for group in groups] == ["active", "active", "cleared", "dismissed", "unknown"]
    assert [group["ordinals"] for group in groups] == [[0], [1], [2], [3], [4]]


def test_same_type_and_level_groups_show_each_lifecycle_in_the_customer_table():
    from vstacklens.products.reporting import native_alert_table

    records = [
        alert("SE_DOWN", 0, level="ALERT_HIGH", state="ALERT_STATE_ON"),
        alert("SE_DOWN", 1, level="ALERT_HIGH", state="ALERT_STATE_DISMISSED"),
        alert("SE_DOWN", 2, level="ALERT_HIGH", state="FUTURE_STATE"),
    ]
    value = module(records)
    value["target_id"] = "target-avi"
    original = deepcopy(value)
    refs = {("target-avi", "native_alert", index): f"E-{index:012X}" for index in range(3)}

    table = native_alert_table(value, refs)

    assert len(table["rows"]) == table["object_total"] == table["record_total"] == 3
    assert [row[1:4] for row in table["rows"]] == [["服务引擎不可用", "高", "1 条"]] * 3
    expected_states = ["状态：活动（待解决）", "状态：已关闭提醒，恢复情况待确认", "状态：尚未确认"]
    for row, expected_state in zip(table["rows"], expected_states):
        assert expected_state in row[4]
    assert set(table["evidence_ids"]) == set(refs.values())
    assert value == original


def test_latest_occurrence_uses_actual_time_and_preserves_all_objects():
    records = [
        alert("VS_DOWN", 0, timestamp=1700000000000, obj_name="业务一"),
        alert("VS_DOWN", 1, timestamp="2024-01-01T08:00:00+08:00", obj_name="业务二"),
        alert("VS_DOWN", 2, timestamp="2024-01-01T00:05:00Z", obj_name="业务一"),
    ]
    group, = group_native_alerts(module(records))
    assert group["last_time"] == "2024-01-01T00:05:00+00:00"
    assert group["object"] == "业务一\n业务二"
    assert group["count"] == 3 and group["ordinals"] == [0, 1, 2]


def test_collection_time_is_not_substituted_for_unknown_occurrence_time():
    value = module([alert("VS_DOWN", 0, timestamp=None, collected_at="2026-11-12T12:00:00Z")])
    group, = group_native_alerts(value)
    assert group["last_time"] == "发生时间未返回"
    assert value["native_alerts"][0]["collected_at"] == "2026-11-12T12:00:00Z"


def test_grouping_does_not_modify_saved_risk_grades_or_identity_algorithms():
    records = [alert("VS_DOWN", 0), alert("VS_DOWN", 1)]
    value = module(records)
    value["checks"] = [{"risk_assessment": {
        "policy": {"mode": "alarms"}, "state": "problem",
        "findings": [{"object_id": "alarm:alert-0", "level": "P3"},
                     {"object_id": "alarm:alert-1", "level": "P2"}]}}]
    original = deepcopy(value)
    assert saved_alarm_grades(value) == {"alarm:alert-0": "P3", "alarm:alert-1": "P2"}
    assert group_native_alerts(value)[0]["count"] == 2
    assert value == original
    assert alarm_identity(records[0]) == "alarm:alert-0"
    source = {"name": "one", "timestamp": 1700000000}
    fields = [None, None, None, None, None, "one", None, 1700000000]
    expected = hashlib.sha256(json.dumps(fields, ensure_ascii=False).encode()).hexdigest()[:20]
    assert alarm_identity(source) == "alarm:" + expected
