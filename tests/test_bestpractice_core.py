"""Offline verification of the BP rule engine, payload and delivery contract."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import sys
from types import ModuleType

from docx import Document
import pytest

from vstacklens.application import bestpractice as bp
from vstacklens.application.desktop_deliveries import read_deliveries
from vstacklens.application.environment_archive import save_archive
from vstacklens.collection.planner import CollectionPlanner
from vstacklens.core.context import RunContext
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.plugins import PluginRegistry
from vstacklens.rules.plugins.bestpractice import BestPracticePlugin


@pytest.fixture(scope="module")
def rulepack():
    return bp._pack()[1]


def _rule(rulepack, number):
    return next(r for r in rulepack if r.rule_id == f"VSL-BP-{number:03}")


def _object(kind, config, key="object-one", label="离线对象"):
    return {"object_type": kind, "object_key": key, "object_name": label, "object_path": "/验收/"+label,
            "properties": config}


def _evaluate(tmp_path, rule, config):
    inv = InventoryNormalizer().normalize({"objects": [_object(rule.object_type, config)]})
    plugins = PluginRegistry()
    plugins.register(BestPracticePlugin.name, BestPracticePlugin())
    rows = RuleExecutor(plugin_registry=plugins).execute(RunContext("offline", "customer", "site", "vc", tmp_path/"unused"),
                                                         inv, [rule])
    return rows[0]


@pytest.mark.parametrize(("number","good","bad","no_data"),[
    (5, {"bp_network":{"vmks":[{"iscsi_bound":True,"active_count":1,"standby_count":0}]}},
        {"bp_network":{"vmks":[{"iscsi_bound":True,"active_count":2,"standby_count":0}]}},
        {"bp_network":{"vmks":[{"iscsi_bound":True,"active_count":None,"standby_count":0}]}}),
    (101, {"ntp_count":2,"ntp_running":True}, {"ntp_count":0,"ntp_running":False}, {"ntp_count":None,"ntp_running":True}),
    (201, {"ha_enabled":True}, {"ha_enabled":False}, {"ha_enabled":None}),
    (303, {"used_pct":79}, {"used_pct":90}, {"used_pct":None}),
    (408, {"is_system_vm":False,"is_template":False,"cpu_hot_add":False},
          {"is_system_vm":False,"is_template":False,"cpu_hot_add":True},
          {"is_system_vm":False,"is_template":False,"cpu_hot_add":None}),
    (501, {"backup_configured":True,"backup_succeeded":True,"backup_age_days":7},
          {"backup_configured":True,"backup_succeeded":False,"backup_age_days":1}, {}),
    (601, {"vsan_enabled":True,"bp_vsan_hosts":[{"label":"主机","has_vsan_vmk":True}]},
          {"vsan_enabled":True,"bp_vsan_hosts":[{"label":"主机","has_vsan_vmk":False}]},
          {"vsan_enabled":True,"bp_vsan_hosts":[{"label":"主机","has_vsan_vmk":None}]}),
])
def test_pass_fail_unavailable_in_all_seven_categories(tmp_path, rulepack, number, good, bad, no_data):
    rule = _rule(rulepack, number)
    assert [_evaluate(tmp_path, rule, d)["result_status"] for d in (good,bad,no_data)] == ["passed","failed","unavailable"]


@pytest.mark.parametrize(("ip_a", "ip_b", "expected"), [
    ("192.0.2.2", "198.51.100.3", "passed"),
    ("192.0.2.2", "192.0.2.3", "failed"),
    (None, None, "unavailable"),
    ("169.254.1.1", "169.254.1.2", "unavailable"),
])
def test_subnet_rules_ignore_link_local_addresses(tmp_path, rulepack, ip_a, ip_b, expected):
    from vstacklens.collection.bestpractice_network import _subnet_pairs

    vmks = [
        {"device": f"vmk{index}", "ip": ip, "netmask": "255.255.0.0" if ip and ip.startswith("169.254.") else "255.255.255.0",
         "ipv6_addresses": [{"ip": f"fe80::{index + 1}", "prefix": 64}],
         "netstack": "defaultTcpipStack", "iscsi_bound": False, "role_group": [role]}
        for index, (ip, role) in enumerate(((ip_a, "management"), (ip_b, "vmotion")))
    ]
    pairs = _subnet_pairs(vmks)
    for number in (11, 12):
        result = _evaluate(tmp_path, _rule(rulepack, number), {"bp_network": {"subnet_pairs": pairs}})
        assert result["result_status"] == expected
    assert pairs[0]["subnet"] == {"passed": [], "failed": ["192.0.2.0/24"], "unavailable": None}[expected]


def test_rulepack_can_extend_with_one_data_only_rule(tmp_path, rulepack):
    expected = ({*range(1,22)} | {*range(101,115)} | {*range(201,210)} | {*range(301,310)}
                | {*range(401,411)} | {501,502} | {*range(601,609)} | {*range(701,737)})
    assert len(rulepack) == len(expected) == 109
    assert all(rule.risk_level.value == "P3" for rule in rulepack if rule.category == "hardening")
    assert {int(r.rule_id.rsplit("-",1)[1]) for r in rulepack} == expected
    plan = CollectionPlanner().build(rulepack)
    assert "bestpractice" in plan.plugin_sources
    assert not plan.performance_metrics
    raw = _rule(rulepack,5).model_dump(mode="json")
    raw["rule_id"] = "VSL-BP-022"
    raw["condition"].update(fail_when="active_count < minimum",pass_when="active_count >= minimum")
    raw["parameters"] = {"minimum": 2}
    from vstacklens.rules.schema_validator import SchemaValidator
    next_rule = SchemaValidator().validate_rule(raw)
    assert _evaluate(tmp_path, next_rule,
        {"bp_network":{"vmks":[{"iscsi_bound":True,"active_count":1,"standby_count":0}]}})["result_status"] == "failed"


@pytest.mark.parametrize(("number","facts","status","level"),[
    (303, {"used_pct":80}, "failed","P3"),
    (303, {"used_pct":89.9}, "failed","P3"),
    (303, {"used_pct":90}, "failed","P2"),
    (502, {"bp_certificates":[{"days_remaining":60}]}, "failed","P3"),
    (502, {"bp_certificates":[{"days_remaining":30}]}, "failed","P2"),
    (502, {"bp_certificates":[{"days_remaining":-1}]}, "failed","P2"),
    (502, {"bp_certificates":[{"days_remaining":61}]}, "passed",None),
    (208, {"cluster_host_count":2,"vsan_enabled":True,"has_witness":True}, "passed",None),
    (208, {"cluster_host_count":2,"vsan_enabled":True,"has_witness":None}, "unavailable",None),
    (208, {"cluster_host_count":2,"vsan_enabled":False}, "passed",None),
    (409, {"is_system_vm":True,"is_template":False,"hardware_version_number":3}, "not_applicable",None),
    (601, {"vsan_enabled":False}, "not_applicable",None),
    (601, {"vsan_enabled":None}, "unavailable",None),
    (16, {"bp_network":{"standard_teaming":[{"policy":"loadbalance_ip"}]}}, "unavailable",None),
    (307, {"bp_luns":[{"psp":"VMW_PSP_FIXED"}]}, "unavailable",None),
    (18, {"bp_network":{"ports":[{"notify_switches":False,"nlb_unicast":True}]}}, "passed",None),
    (18, {"bp_network":{"ports":[{"notify_switches":False,"nlb_unicast":None}]}}, "unavailable",None),
    (18, {"bp_network":{"ports":[{"notify_switches":False,"nlb_unicast":False}]}}, "failed","P3"),
    (8, {"bp_network":{"uplinks":[{"in_use":True,"link":"down","speed_mb":None}]}}, "failed","P2"),
    (8, {"bp_network":{"uplinks":[{"in_use":True,"link":"up","speed_mb":1000,"vsan":True,"all_flash":True}]}}, "failed","P2"),
    (8, {"bp_network":{"uplinks":[{"in_use":True,"link":"up","speed_mb":1000,"vsan":True,"all_flash":None}]}}, "unavailable",None),
    (12, {"bp_network":{"subnet_pairs":[{"same_subnet":True,"both_iscsi_bound":True}]}}, "passed",None),
])
def test_thresholds_exceptions_and_manual_review(tmp_path, rulepack, number, facts, status, level):
    result = _evaluate(tmp_path,_rule(rulepack,number),facts)
    assert (result["result_status"],result["risk_level"]) == (status,level)
    if number in {16,307}:
        assert result["evidence"]["bestpractice_objects"][0]["manual_review"]


@pytest.mark.parametrize(("number", "facts", "message"), [
    (110, {"power_high_performance": False, "power_policy": "Balanced"},
     "电源策略为 Balanced。时延敏感业务建议高性能，请按业务确认，巡检未判为配置错误。"),
    (409, {"is_system_vm": False, "is_template": False, "hardware_version_number": 14},
     "虚拟硬件版本为 vmx-14。请按兼容性和升级计划评估，巡检未判为配置错误。"),
])
def test_manual_review_is_excluded_from_compliance(tmp_path, rulepack, number, facts, message):
    rule = _rule(rulepack, number)
    row = _evaluate(tmp_path, rule, facts)
    assert row["result_status"] == "unavailable" and row["risk_level"] is None
    evidence = row["evidence"]["bestpractice_objects"][0]
    assert evidence["manual_review"] and evidence["detail_zh"] == message
    env = {"host": "vc.invalid", "port": 443, "name": "离线", "customer_name": ""}
    payload, incomplete = bp._payload(env, "offline", "1", [rule], {}, [row], False)
    summary = payload["summary"]
    item = next(item for category in payload["categories"] for item in category["items"])
    assert item["checked_count"] == item["failed_count"] == 0
    assert summary["checked"] == summary["passed"] == summary["failed"] == 0
    assert summary["unavailable"] == 1 and not incomplete
    assert message in payload["collection_notes"]


@pytest.fixture
def request_args(tmp_path):
    db=tmp_path/"test.db"
    env=save_archive(db,name="合成环境",address="192.0.2.10:8443",customer_name="离线客户",username="fixture-user")
    return bp.BestPracticeRequest(env, db, tmp_path/"reports", "Fixture-Random-Secret-20261130")


@pytest.fixture
def mock_inventory():
    combined={
        "device":"vmk0","label":"vmk0","portgroup":"管理网络","switch":"vSwitch0",
        "management":True,"vmotion":False,"vsan":True,"dhcp":False,"iscsi_bound":False,
        "services":["management","vsan"],"ip":"192.0.2.10","netmask":"255.255.255.0",
        "gateway":"192.0.2.1","mtu":9000,"switch_mtu":1500,"netstack":"defaultTcpipStack",
    }
    return {"collection_status":"collected","collection_notes":[],"objects":[
        _object("vCenter",{"version":"8.0.3"},key="vc",label="模拟 vCenter"),
        _object("HostSystem",{"cluster":"模拟集群","dns_count":2,"bp_network":{
            "ports":[{"name":"管理网络","label":"管理网络","switch":"vSwitch0","vlan":10,"management":True,
                      "vsan":True,"vmotion":False,"storage":False,"vm_traffic":False,"usable_count":1,"separate_management_switches":False}],
            "vmks":[combined,{**combined,"label":"vmk1","device":"vmk1","ip":"192.0.2.11","management":False}],
            "subnet_pairs":[{"label":"vmk0 / vmk1","same_subnet":True,"both_iscsi_bound":False,"distinct_roles":True}],
            "switches":[{"name":"vSwitch0","type":"standard","mtu":1500,"uplinks":["vmnic0"],"teaming":{"policy":"loadbalance_srcid","active":["vmnic0"],"standby":[],"notify_switches":True,"failback":True,"failure_detection":"link"}}],
            "pnics":[{"device":"vmnic0","speed_mb":1000,"link":"up","switch":"vSwitch0","driver":"ixgben","firmware":None}],
        }},key="host-1",label="主机甲"),
    ]}


def _stub(monkeypatch, raw, observed, *, broken=False):
    class MockCollector:
        def __init__(self, host, username, password, port, verify, **_):
            observed["connection"] = (host, username, port, verify)
            assert password

        def collect(self, run, plan, progress):
            assert "bestpractice" in plan.plugin_sources
            assert plan.properties
            observed["collection_count"] = observed.get("collection_count",0)+1
            progress("正在采集模拟主机",45)
            return deepcopy(raw)

    def render(payload,out_dir):
        observed["renderer_calls"] = observed.get("renderer_calls",0)+1
        observed["render_summary"] = deepcopy(payload["summary"])
        if broken:
            (out_dir/"broken.docx").write_bytes(b"not an Office document")
            raise RuntimeError("synthetic renderer error")
        html=out_dir/"index.html"
        word=out_dir/(payload["meta"]["report_name"]+".docx")
        html.write_text("离线报告占位文件",encoding="utf-8")
        doc=Document()
        doc.add_paragraph("模拟已生成 Word")
        doc.save(word)
        return {"HTML":html,"Word":word}

    monkeypatch.setattr(bp,"PyVmomiCollector",MockCollector)
    module=ModuleType("vstacklens.reports.bestpractice_report")
    module.render_bestpractice_reports=render
    monkeypatch.setitem(sys.modules,module.__name__,module)


def test_fresh_run_schema_network_findings_and_independent_history(monkeypatch, request_args, mock_inventory):
    observed={}
    _stub(monkeypatch,mock_inventory,observed)
    before=request_args.db_path.read_bytes()
    events=[]
    result=bp.run_bestpractice(request_args,lambda pct,step:events.append((pct,step)))
    assert result.status=="partial", result
    assert request_args.db_path.read_bytes()==before
    with sqlite3.connect(request_args.db_path) as db:
        assert db.execute("SELECT count(*) FROM inspection_runs").fetchone()[0]==0
        assert db.execute("SELECT count(*) FROM findings").fetchone()[0]==0
    assert observed["connection"]==("192.0.2.10","fixture-user",8443,False)
    assert observed["renderer_calls"]==observed["collection_count"]==1
    assert [p for p,_ in events]==sorted(p for p,_ in events)
    path=result.result_path
    assert path.parent.parent.parent.name=="bestpractice"
    assert "（最佳实践）" in path.parent.name
    data=json.loads(path.read_text("utf-8"))
    assert data["schema_version"]=="bp-1"
    assert data["summary"]==result.counts==observed["render_summary"]
    assert [c["key"] for c in data["categories"]]==list(bp.CATEGORIES)
    assert data["meta"]["rule_count"] == 109
    items={r["rule_id"]:r for c in data["categories"] for r in c["items"]}
    expected={"VSL-BP-001","VSL-BP-003","VSL-BP-010","VSL-BP-011","VSL-BP-012","VSL-BP-013","VSL-BP-015"}
    assert all(items[id]["status"]=="failed" for id in expected)
    assert all(r["level"] in bp.ORDER if r["status"]=="failed" else r["level"] is None for r in items.values())
    counts=data["summary"]
    assert counts["checked"]==counts["passed"]+counts["failed"]
    assert counts["checked"]+counts["not_applicable"]+counts["unavailable"]==73
    assert sum(counts["by_level"].values())==counts["failed"]
    assert len(data["network_overview"]) == 1
    assert {"pnics","switches","portgroups","vmks"} <= data["network_overview"][0].keys()
    assert data["network_overview"][0]["vmks"][0]["gateway"]=="192.0.2.1"
    assert set(result.report_paths)=={"HTML","Word"} and all(p.is_file() for p in result.report_paths.values())
    assert Document(result.report_paths["Word"]).paragraphs
    meta=json.loads((path.parent/"desktop-task.json").read_text("utf-8"))
    assert meta["kind"]=="bestpractice"
    assert (path.parent/"inventory.json").is_file()
    items, formats, records = read_deliveries(request_args.report_root,request_args.db_path,request_args.env_id)
    assert len(items)==len(formats)==len(records)==1
    assert items[0].report_type=="最佳实践巡检"
    assert records[0]["run_status"]=="partial"
    assert request_args.password.encode() not in path.read_bytes()


def test_cancel_retains_partial_data_and_skips_renderer(monkeypatch, request_args, mock_inventory):
    observed={}
    raw={**mock_inventory,"collection_status":"cancelled"}
    _stub(monkeypatch,raw,observed)
    result=bp.run_bestpractice(request_args)
    assert result.status=="cancelled"
    assert result.result_path.is_file() and not result.report_paths and "renderer_calls" not in observed
    items,_,records=read_deliveries(request_args.report_root,request_args.db_path,request_args.env_id)
    assert not items and records[0]["run_status"]=="cancelled"


def test_missing_credentials_does_not_collect(monkeypatch, request_args):
    def unexpected(*_, **__):
        pytest.fail("不可在缺少会话密码时发起连接")
    monkeypatch.setattr(bp,"PyVmomiCollector",unexpected)
    request_args.password=None
    result=bp.run_bestpractice(request_args)
    assert result.status=="needs_credentials"
    assert not request_args.report_root.exists()


def test_completed_and_report_failure_are_distinguished(monkeypatch, request_args, mock_inventory, rulepack):
    monkeypatch.setattr(bp,"_pack",lambda:("1.0.0",[_rule(rulepack,104)]))
    observed={}
    _stub(monkeypatch,mock_inventory,observed)
    result=bp.run_bestpractice(request_args)
    assert result.status=="completed"
    _stub(monkeypatch,mock_inventory,observed,broken=True)
    failed=bp.run_bestpractice(request_args)
    assert failed.status=="partial" and failed.result_path.is_file()
    assert failed.result_path.parent != result.result_path.parent
    assert not failed.report_paths and not list(failed.result_path.parent.glob("*.docx"))
    assert result.report_paths["Word"].is_file()



def test_mock_sdk_to_bp_payload_preserves_network_and_vsan_evidence(monkeypatch,request_args):
    from types import SimpleNamespace as NS
    from pyVim import connect
    from pyVmomi import vim
    from test_bestpractice_collection import _host
    from vstacklens.collection import bestpractice_inventory as collector_impl

    primary=_host()
    secondary=_host("beta","host-2",1500,combined=False)
    cluster=NS(_moId="cluster-1",name="合成双节点",host=[primary,secondary],datastore=[],
               configurationEx=NS(vsanConfigInfo=NS(enabled=True,faultDomainConfig=NS(faultDomains=[NS(name="域A"),NS(name="域B")])),
                                  dasConfig=NS(enabled=True),drsConfig=NS(enabled=True,defaultVmBehavior="fullyAutomated")),
               summary=NS(currentEVCModeKey=None))
    primary.parent=secondary.parent=cluster
    content=NS(about=NS(apiType="VirtualCenter",name="模拟 vCenter",version="8.0.3",instanceUuid="mock-vc"))
    session=NS(RetrieveContent=lambda:content)
    calls=[]
    monkeypatch.setattr(connect,"SmartConnect",lambda **_:session)
    monkeypatch.setattr(connect,"Disconnect",lambda si:calls.append("disconnect"))
    monkeypatch.setattr(collector_impl,"_discover",lambda _,types,c:
        ({t:([primary,secondary] if t is vim.HostSystem else [cluster] if t is vim.ClusterComputeResource else [])
          for t in types},0))
    health=NS(groups=[NS(groupTests=[NS(testName="vSAN Object Health",testId="test-object",testHealth="red")])])

    def get_config(**kwargs):
        calls.append("get_config")
        assert kwargs["cluster"] is cluster
        return NS(dataEfficiencyConfig=NS(dedupEnabled=True,compressionEnabled=True),
                  dataEncryptionConfig=NS(encryptionEnabled=True))

    monkeypatch.setattr(collector_impl,"_vsan_handles",lambda *_:{
        "vsan-cluster-config-system":NS(VsanClusterGetConfig=get_config),
        "vsan-stretched-cluster-system":NS(GetWitnessHosts=lambda **_: [NS(host=NS(name="witness"))]),
        "vsan-cluster-health-system":NS(VsanQueryVcClusterHealthSummary=lambda **_:health),
        "vsan-cluster-object-system":NS(QueryObjectIdentities=lambda **_: NS(identities=[
            NS(uuid="c20fbaf0-1fbc-451a-bdac-001122334455",type="vdisk",spbmProfileName="示例策略")]),
            VosQueryVsanObjectInformation=lambda **_: [
                NS(vsanObjectUuid="c20fbaf0-1fbc-451a-bdac-001122334455",spbmComplianceResult=NS(complianceStatus="nonCompliant"))]),
    })
    original=bp.PyVmomiCollector
    observed={}
    _stub(monkeypatch,{},observed)
    monkeypatch.setattr(bp,"PyVmomiCollector",original)
    result=bp.run_bestpractice(request_args)
    assert result.status=="partial", result
    payload=json.loads(result.result_path.read_text("utf-8"))
    findings={p["rule_id"]:p for section in payload["categories"] for p in section["items"]}
    for number in (1,3,8,10,11,12,13,14,15,19,21,301,302,602,603,605,606):
        assert findings[f"VSL-BP-{number:03}"]["status"]=="failed", (number,findings[f"VSL-BP-{number:03}"])
    assert findings["VSL-BP-208"]["status"]=="passed"
    assert findings["VSL-BP-601"]["status"]=="passed"
    assert findings["VSL-BP-501"]["status"]=="unavailable"
    assert payload["inventory_overview"]["vsan_clusters"]==1
    assert len(payload["network_overview"])==2
    captured=json.loads((result.result_path.parent/"inventory.json").read_text("utf-8"))
    cluster_config=next(row["properties"] for row in captured["objects"] if row["object_type"]=="ClusterComputeResource")
    assert cluster_config["has_witness"] and cluster_config["vsan_all_flash"] and cluster_config["vsan_encryption_enabled"]
    assert cluster_config["vsan_fault_domain_count"]==2
    assert calls==["get_config","disconnect"] and observed["renderer_calls"]==1
