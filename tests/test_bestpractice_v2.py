"""V2 policy and read-only evidence boundaries, with SDK substitutes."""
from types import SimpleNamespace as NS

import pytest

from test_bestpractice_core import _evaluate, _rule, rulepack
from test_bestpractice_collection import _host, _network
from vstacklens.application.bestpractice import _payload
from vstacklens.collection import bestpractice_v2 as sdk


@pytest.mark.parametrize(("version","options","status"), [
    ("8.0.3", {"Config.HostAgent.plugins.solo.enableMob": "TRUE"}, "failed"),
    ("8.0.3", {}, "not_applicable"),
    ("8.0.3", None, "unavailable"),
    ("6.7.0", {"Config.HostAgent.plugins.solo.enableMob": True}, "not_applicable"),
])
def test_host_hardening_distinguishes_absent_key_from_unreadable(tmp_path, rulepack, version, options, status):
    rule = _rule(rulepack, 701)
    row = _evaluate(tmp_path, rule, {"esxi_version":version, "host_hardening_options":options})
    assert row["result_status"] == status
    assert row["risk_level"] == ("P3" if status == "failed" else None)
    if status == "not_applicable" and options == {}:
        assert "该版本无此参数" in row["evidence"]["bestpractice_objects"][0]["detail_zh"]


@pytest.mark.parametrize(("key","esxi","value","expected"), [
    ("Config.HostAgent.vmacore.soap.sessionTimeout","7.0.3","30","passed"),
    ("Config.HostAgent.vmacore.soap.sessionTimeout","8.0.3","30","failed"),
    ("UserVars.ESXiShellTimeOut","7.0.3",900,"passed"),
    ("UserVars.ESXiShellTimeOut","8.0.3",600,"passed"),
])
def test_host_hardening_baseline_depends_on_release(tmp_path,rulepack,key,esxi,value,expected):
    rule = next(r for r in rulepack if r.category=="hardening" and
                r.report["bestpractice"]["option"]["key"]==key)
    assert _evaluate(tmp_path,rule,{"esxi_version":esxi,"host_hardening_options":{key:value}})["result_status"]==expected


def test_vm_defaults_templates_and_reference_counts(tmp_path,rulepack):
    rule = _rule(rulepack,724)  # RemoteDisplay.maxConnections
    assert rule.report["bestpractice"]["option"]["key"] == "RemoteDisplay.maxConnections"
    facts={"is_system_vm":False,"is_template":False,"esxi_version":"7.0.3","vm_hardening_options":{}}
    row = _evaluate(tmp_path,rule,facts)
    assert row["result_status"]=="failed"
    assert row["evidence"]["bestpractice_objects"][0]["observed"]["当前值"]=="未设置（默认 40）"
    assert _evaluate(tmp_path,rule,{**facts,"is_template":True})["result_status"]=="not_applicable"
    assert _evaluate(tmp_path,rule,{**facts,"vm_hardening_options":None})["result_status"]=="unavailable"
    dnd=next(r for r in rulepack if "bp_vm_option:isolation.tools.dnd.disable" in r.data_source.api_paths)
    assert _evaluate(tmp_path,dnd,{**facts,"esxi_version":"8.0.3"})["result_status"]=="passed"
    rule101=_rule(rulepack,101)
    passed=_evaluate(tmp_path,rule101,{"ntp_running":True,"ntp_count":2})
    env={"host":"vc.invalid","port":443,"name":"离线","customer_name":""}
    payload,incomplete=_payload(env,"f","2",[rule,rule101],{},[row,passed],False)
    s=payload["summary"]
    assert s["checked"]==s["passed"]==1 and s["failed"]==s["by_level"]["P3"]==0 and not incomplete
    assert s["by_category"]["hardening"]=={"checked":1,"passed":0,"failed":1,"unavailable":0}
    assert payload["categories"][-1]["items"][0]["object_type"]=="VirtualMachine"


def _nfs(volume_type_a="NFS", volume_type_b="NFS", remote_b="store.invalid", second=True):
    def host(id_,protocol,remote):
        volume=NS(type=protocol,remoteHost=remote,remotePath="/exports/shared")
        mount=NS(path="/vmfs/volumes/shared",mounted=True)
        host=NS(_moId=id_,name=id_,runtime=NS(connectionState="connected"),
                config=NS(fileSystemVolume=NS(mountInfo=[NS(mountInfo=mount,volume=volume)])))
        return host, NS(key=host,mountInfo=mount)
    h1,m1=host("a",volume_type_a,"store.invalid")
    h2,m2=host("b",volume_type_b,remote_b)
    store=NS(host=[m1,m2] if second else [m1],info=NS(nas=NS()))
    return sdk.nfs_mount_facts(store,"nfs",{"a":h1,"b":h2})


@pytest.mark.parametrize(("number","facts","status"), [
    (114,{"bp_management_firewall":[{"label":"SSH","allows_all":True}]},"unavailable"),
    (114,{"bp_management_firewall":[{"label":"SSH","allows_all":False}]},"passed"),
    (209,{"vcls_applicable":True,"vcls_enabled":False},"failed"),
    (209,{"vcls_applicable":False,"vcls_enabled":None},"not_applicable"),
    (308,_nfs(volume_type_b="NFS41"),"failed"),
    (308,_nfs(second=False),"not_applicable"),
    (309,_nfs(remote_b="192.0.2.70"),"failed"),
    (309,_nfs(),"passed"),
    (410,{"is_system_vm":False,"is_template":False,"tools_periodic_sync":True},"unavailable"),
    (607,{"vsan_enabled":True},"unavailable"),
    (607,{"vsan_enabled":True,"production_ftt_zero_count":1},"failed"),
    (608,{"vsan_throttle_applicable":True,"vsan_resync_throttle":0},"passed"),
    (608,{"vsan_throttle_applicable":True,"vsan_resync_throttle":512},"failed"),
    (608,{"vsan_throttle_applicable":True,"vsan_resync_throttle":None},"unavailable"),
])
def test_operational_rules(tmp_path,rulepack,number,facts,status):
    row=_evaluate(tmp_path,_rule(rulepack,number),facts)
    assert row["result_status"]==status
    if number==410 or (number==114 and status=="unavailable"):
        assert row["evidence"]["bestpractice_objects"][0]["manual_review"]


def test_vcls_reads_only_exact_cluster_option():
    calls=[]
    cluster=NS(_moId="domain-c51")
    key="config.vcls.clusters.domain-c51.enabled"
    def read(*,name):
        calls.append(name)
        return [NS(key=key,value="false")]
    content=NS(setting=NS(QueryOptions=read))
    assert sdk.vcls_state(content,cluster,"7.0.0",True)["vcls_applicable"] is False
    assert sdk.vcls_state(content,cluster,"8.0.3",False)["vcls_applicable"] is False
    assert sdk.vcls_state(content,cluster,"8.0.3",True)=={"vcls_applicable":True,"vcls_enabled":False}
    assert calls==[key]
    assert sdk.vcls_state(NS(),cluster,"8.0.3",True)["vcls_enabled"] is None


def test_firewall_and_option_fact_filters():
    inbound=lambda key: NS(key=key,enabled=True,userControllable=True,ipListUserConfigurable=True,
                           rule=[NS(direction="inbound")],allowedHosts=NS(allIp=True))
    allowed=inbound("sshServer")
    fixed=inbound("vSphereClient")
    fixed.ipListUserConfigurable=False
    assert sdk.management_firewall(NS(firewall=NS(ruleset=[allowed,fixed,inbound("iSCSI")])) )==[
        {"label":"sshserver","allows_all":True}]
    entries=[NS(key="Security.PasswordHistory",value=5),NS(key="Unrelated.AuthSecret",value="fixture")]
    assert sdk.selected_options(entries,{"Security.PasswordHistory"})=={"Security.PasswordHistory":5}
    assert sdk.selected_options(None,{"Security.PasswordHistory"}) is None


@pytest.mark.parametrize(("separate","expected"), [(False,"failed"),(True,"passed")])
def test_management_kernel_on_second_switch_is_redundant(tmp_path,rulepack,separate,expected):
    host=_host()
    cfg=host.config
    net=cfg.network
    cfg.virtualNicManagerInfo.netConfig[0].selectedVnic.append("vmk1")
    if separate:
        switch=net.vswitch[0]
        net.vswitch.append(NS(name="vSwitch1",mtu=switch.mtu,pnic=["vmnic1"],spec=switch.spec))
        net.portgroup.append(NS(spec=NS(name="Mgmt2",vswitchName="vSwitch1",vlanId=18,policy=net.portgroup[0].spec.policy)))
        net.vnic[1].spec.portgroup="Mgmt2"
    facts,_=_network(host)
    assert _evaluate(tmp_path,_rule(rulepack,1),{"bp_network":facts})["result_status"]==expected


@pytest.mark.parametrize(("bound","active","standby","general","binding"), [
    (True,1,0,"not_applicable","passed"), (True,1,1,"not_applicable","failed"),
    (False,1,0,"failed","not_applicable"),(False,2,0,"passed","not_applicable"),
    (None,1,0,"unavailable","unavailable"),
])
def test_iscsi_binding_uses_its_own_uplink_policy(tmp_path,rulepack,bound,active,standby,general,binding):
    facts={"iscsi_bound":bound,"storage":True,"active_count":active,"standby_count":standby,"usable_count":active+standby}
    evidence={"bp_network":{"ports":[facts],"vmks":[facts]}}
    assert _evaluate(tmp_path,_rule(rulepack,4),evidence)["result_status"]==general
    assert _evaluate(tmp_path,_rule(rulepack,5),evidence)["result_status"]==binding



class _Long(int):
    pass


def test_sdk_integer_options_reach_hardening_and_throttle_rules(tmp_path, rulepack):
    from vstacklens.collection.bestpractice_inventory import _number

    key = "UserVars.DcuiTimeOut"
    throttle = sdk.THROTTLE_KEY
    raw = [NS(key=key, value=_Long(600)), NS(key=key, value=600),
           NS(key=throttle, value=_Long(512))]
    values = sdk.selected_options(raw, {key, throttle})
    assert type(values[key]) is type(values[throttle]) is int
    hardening = next(r for r in rulepack if sdk.HOST_OPTION+key in r.data_source.api_paths)
    for inputs in (values, {key: _Long(600)}):
        assert _evaluate(tmp_path,hardening,{"esxi_version":"7.0.3","host_hardening_options":inputs})["result_status"]=="passed"
    assert _evaluate(tmp_path,_rule(rulepack,608),{"vsan_throttle_applicable":True,
                   "vsan_resync_throttle":_number(values[throttle])})["result_status"]=="failed"

    boolean = sdk.selected_options([NS(key=key,value=True)],{key})
    assert boolean[key] is True and _number(boolean[key]) is None
    assert _evaluate(tmp_path,hardening,{"esxi_version":"7.0.3","host_hardening_options":boolean})["result_status"]=="unavailable"
    assert sdk.selected_options([NS(key=key,value=True),NS(key=key,value=_Long(1))],{key})[key] is None


@pytest.mark.parametrize(("tools", "status", "manual"), [
    ({"syncTimeWithHost":True}, "unavailable", True),
    ({"syncTimeWithHost":False}, "passed", False),
    ({}, "unavailable", False),
])
def test_tools_periodic_sync_reads_real_sdk_property(tmp_path,monkeypatch,rulepack,tools,status,manual):
    from pyVim import connect
    from pyVmomi import vim
    from vstacklens.collection import bestpractice_inventory
    from vstacklens.collection.collection_plan import CollectionPlan
    from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
    from vstacklens.core.context import RunContext

    vm = NS(_moId="vm-1",name="离线虚拟机",config=NS(template=False,tools=NS(**tools)))
    content = NS(about=NS(apiType="VirtualCenter",name="模拟 vCenter",version="8.0.3",instanceUuid="fixture"))
    monkeypatch.setattr(connect,"SmartConnect",lambda **_:NS(RetrieveContent=lambda:content))
    monkeypatch.setattr(connect,"Disconnect",lambda *_:None)
    monkeypatch.setattr(bestpractice_inventory,"_discover",lambda _,types,c:
                        ({t:[vm] if t is vim.VirtualMachine else [] for t in types},0))
    plan=CollectionPlan(properties={"VirtualMachine":{"bp_vm_periodic_sync"}},plugin_sources={"bestpractice"})
    c=PyVmomiCollector("vc.invalid","offline","fixture-secret",443,False)
    raw=c.collect(RunContext("offline","cus","site","env",tmp_path/"unused"),plan)
    props=raw["objects"][1]["properties"]
    assert props["tools_periodic_sync"] is tools.get("syncTimeWithHost")
    result=_evaluate(tmp_path,_rule(rulepack,410),props)
    assert result["result_status"]==status
    assert result["evidence"]["bestpractice_objects"][0]["manual_review"]==manual
    assert result["risk_level"] is None


@pytest.mark.parametrize(("reply", "enabled", "status"), [
    ("absent", True, "passed"),
    ("denied", None, "unavailable"),
    ("duplicate", None, "unavailable"),
    ("invalid", None, "unavailable"),
])
def test_vcls_only_invalid_name_means_default(tmp_path,rulepack,reply,enabled,status):
    from pyVmomi import vim
    calls=[]
    key="config.vcls.clusters.domain-c51.enabled"
    def query(*,name):
        calls.append(name)
        if reply=="absent":
            raise vim.fault.InvalidName()
        if reply=="denied":
            raise vim.fault.NoPermission()
        return ([NS(key=key,value=False), NS(key=key,value=True)] if reply=="duplicate"
                else [NS(key=key,value="unknown")])
    facts=sdk.vcls_state(NS(setting=NS(QueryOptions=query)),NS(_moId="domain-c51"),"8.0.3",True)
    assert calls==[key] and facts["vcls_enabled"] is enabled
    assert _evaluate(tmp_path,_rule(rulepack,209),facts)["result_status"]==status


@pytest.mark.parametrize(("changes","source","status","manual"), [
    ({}, NS(allIp=True), "unavailable", True),
    ({}, NS(allIp=False), "passed", False),
    ({"enabled":False}, NS(allIp=True), "not_applicable", False),
    ({"ipListUserConfigurable":False}, NS(allIp=True), "not_applicable", False),
    ({}, None, "unavailable", False),
])
def test_firewall_readable_acl_without_new_sdk_flag(tmp_path,rulepack,changes,source,status,manual):
    facts={"key":"sshServer","enabled":True,"rule":[NS(direction="inbound")],"allowedHosts":source}
    records=sdk.management_firewall(NS(firewall=NS(ruleset=[NS(**(facts|changes))])))
    result=_evaluate(tmp_path,_rule(rulepack,114),{"bp_management_firewall":records})
    assert result["result_status"]==status
    assert result["evidence"]["bestpractice_objects"][0]["manual_review"]==manual
