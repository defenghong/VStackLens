from vstacklens.reports.standard_wording import describe
from vstacklens.reports.category_mapping import _lifecycle_members

def test_memory_units_preserve_saved_value_and_threshold():
    source={"rule_id":"VSL-HOST-006","current_value":95.2,"expected_value":"<85"}
    assert describe(source,{})==("内存使用率 95.2%","内存使用率应低于 85%。")
    source.update(rule_id="VSL-VM-005",current_value=7340.12,expected_value="<512")
    assert describe(source,{})==("内存气球回收或交换量 7340.12 MB","内存气球回收或交换量应低于 512 MB。")

def test_lifecycle_members_keep_grades_and_source_identity():
    source={"rule_id":"VSL-HOST-027","object_key":"esxi-lifecycle:7.0","risk_level":"P2",
            "observed_detail":{"lifecycle_host_names":["主机甲","主机乙"]}}
    rows=list(_lifecycle_members([source],{"HostSystem":[{"object_name":"主机甲","object_key":"host-1"}]}))
    assert [(row["object_name"],row["object_key"],row["risk_level"]) for row in rows]==[
      ("主机乙","lifecycle-host:esxi-lifecycle:7.0:主机乙","P2"),("主机甲","host-1","P2")]
    assert source["object_key"]=="esxi-lifecycle:7.0"

def test_saved_parameters_and_missing_inventory_do_not_hide_known_evidence():
    source={"rule_id":"VSL-HOST-008","current_value":20,"expected_value":">90",
            "evidence":{"parameters":{"host_certificate_warning_days":60}}}
    assert describe(source,{"host_certificate_days_remaining":None})==(
        "证书剩余有效期 20 天","证书剩余有效期应高于 60 天。")
    assert describe({"rule_id":"VSL-DS-008","current_value":1},{})[1]=="活动路径数量应至少为 2 条。"

def test_many_metric_objects_keep_complete_details_and_a_bounded_summary():
    from copy import deepcopy
    from test_standard_report_content_20261112 import asset, report, result
    from vstacklens.reports.customer_view import get_customer_problem_view
    hosts=[asset("HostSystem",f"host-{i}",memory_usage_avg=95.2) for i in range(100)]
    rows=[result("VSL-HOST-006","HostSystem",host["object_key"],"failed",level="P2",
                 current_value=95.2,expected_value="<85",
                 evidence_summary_zh=host["object_key"]+" 当前值为 95.2，建议状态为 < 85%。") for host in hosts]
    saved=report({"HostSystem":hosts},rows)
    original=deepcopy(saved.caliber_inputs)
    display=get_customer_problem_view(saved).categories[0].display
    assert len(display["current"])<300
    assert len(display["technical"]["rows"])==100
    assert all("95.2%" in row[1] for row in display["technical"]["rows"])
    assert all("当前值为" not in row[1] and "建议状态为" not in row[1] for row in display["technical"]["rows"])
    assert all(line.strip() not in {"%","MB"} for row in display["technical"]["rows"] for line in row[1].splitlines())
    assert saved.caliber_inputs==original
