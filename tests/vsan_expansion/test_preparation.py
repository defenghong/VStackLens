"""Preparation attestations, shared plan values and credential-free refresh."""
from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from vstacklens.vsan_expansion.controller import Controller
from vstacklens.vsan_expansion.executor import commands
from vstacklens.vsan_expansion.fixtures import example_plan, load_scene
from vstacklens.vsan_expansion.model import now
from vstacklens.vsan_expansion.planning.preparation import REQUIRED, RECOMMENDED, address_table, fqdn
from vstacklens.vsan_expansion.readers.live import Credentials, LiveReader
from vstacklens.vsan_expansion.store import Repository
from vstacklens.vsan_expansion.store.repository import read_json, write_json


def ready(tmp_path,scene="standard"):
    snapshot = load_scene(scene)
    c = Controller(Repository(tmp_path))
    c.load(snapshot,example_plan(snapshot))
    for f in c.findings:
        if f.grade == "confirm": c.confirm(f.code,True)
    return c


def confirm_required(c):
    for row in c.manuals():
        if row["stage"] == "before" and row.get("tier") == REQUIRED:
            c.verify_manual(row["id"],"客户","客户甲","客户提供并已核对")


def test_required_and_recommended_confirmations_are_auditable_and_saved(tmp_path):
    c = ready(tmp_path)
    assert {r["id"] for r in c.missing_preparation()} == {"physical_network","management_network","dns_records","address_availability"}
    dns = next(r for r in c.manuals() if r["id"] == "dns_records")
    assert not any(term in str(dns) for term in ("外网","互联网","连网"))
    assert "未配置 DNS 时，域内或跨域按域名访问可能出现问题。" in dns["why"]
    confirm_required(c)
    assert not c.missing_preparation()
    advisory = [r for r in c.preparation() if r.get("tier") == RECOMMENDED]
    assert len(advisory) == 3 and all(r["confirmation"]["label"] == "未确认（建议项）" for r in advisory)
    saved = read_json(c.save())
    row = next(r for r in saved["preparation_checklist"] if r["id"] == "dns_records")
    assert row["confirmation"]["confirmation_party"] == "客户" and row["confirmation"]["operator"] == "客户甲"
    assert row["confirmation"]["at"] and row["confirmation"]["note"]
    assert saved["address_plan"] == c.address_plan()


@pytest.mark.parametrize("change",["hostname","ip"])
def test_planned_hostname_or_ip_invalidates_dns_and_address_attestations(tmp_path,change):
    c = ready(tmp_path)
    confirm_required(c)
    if change == "hostname": c.plan["base"]["hostname"] = "new-planned-name"
    else: c.plan["network"]["vmks"]["vsan"]["ip"] = "198.18.30.44"
    c.evaluate()
    invalidated = "dns_records" if change == "hostname" else "address_availability"
    retained = "address_availability" if change == "hostname" else "dns_records"
    assert invalidated not in c.manual_states and retained in c.manual_states
    assert {r["id"] for r in c.missing_preparation()} == {invalidated}


def test_three_packet_no_reply_probe_auto_verifies_only_matching_valid_ips(tmp_path):
    c = ready(tmp_path)
    for key,row in c.plan["network"]["vmks"].items():
        c.plan["probe_results"][key] = {"ip":row["ip"],"reply":False,"packets":3,"at":now(),"source_host":"esxi01","source_vmk":"vmk2"}
    c.evaluate()
    state = c.manual_states["address_availability"]
    assert state["status"] == "verified" and state["automatic"] and state["confirmation_party"] is None
    c.plan["network"]["vmks"]["vsan"]["ip"] = "198.18.30.44"
    c.evaluate()
    assert "address_availability" not in c.manual_states


def test_confirmation_party_and_name_cannot_be_omitted(tmp_path):
    c = ready(tmp_path)
    with pytest.raises(ValueError): c.verify_manual("dns_records","软件","客户甲")
    with pytest.raises(ValueError): c.verify_manual("dns_records","客户","")
    assert "dns_records" not in c.manual_states


def test_cli_refresh_keeps_valid_confirmation_and_exported_checklist_in_sync(tmp_path):
    c = ready(tmp_path)
    doc = {"required_confirmations":[]}
    commands.confirmation_document(doc,c.snapshot,c.plan)
    row = next(r for r in doc["required_confirmations"] if r["code"] == "MANUAL/dns_records")
    row.update(confirmed=True,confirmation_party="客户",operator="客户甲",note="记录一致")
    commands.confirmation_document(doc,c.snapshot,c.plan)
    dns = next(r for r in doc["preparation_checklist"] if r["id"] == "dns_records")
    assert dns["satisfied"] and dns["confirmation"]["operator"] == "客户甲" and dns["confirmation"]["note"] == "记录一致"
    assert doc["manual_states"]["dns_records"] == dns["confirmation"]
    c.plan["base"]["hostname"] = "changed-name"
    commands.confirmation_document(doc,c.snapshot,c.plan)
    assert not next(r for r in doc["required_confirmations"] if r["code"] == "MANUAL/dns_records")["confirmed"]
    assert not next(r for r in doc["preparation_checklist"] if r["id"] == "dns_records")["satisfied"]


def test_address_provenance_marks_modified_carried_values_and_shared_vmk(tmp_path):
    c = ready(tmp_path,"shared-vmk")
    rows = c.address_plan()
    ips = [r for r in rows if r["id"].startswith("vmk.") and r["id"].endswith(".ip")]
    assert len(ips) == 1 and "vMotion" in ips[0]["label"] and "vSAN" in ips[0]["label"]
    assert next(r for r in rows if r["id"] == "management.ip")["editable"] is False
    inherited = next(r for r in rows if r["id"] == "base.ntp_servers")
    assert inherited["consistent_hosts"] == 3 and "esxi01" in inherited["source"]
    c.plan["base"]["ntp_servers"] = ["192.0.2.124"]
    assert next(r for r in c.address_plan() if r["id"] == "base.ntp_servers")["source_kind"] == "modified"


def test_dns_check_resolves_planned_name_and_reverse_management_only_as_hint(tmp_path,monkeypatch):
    from vstacklens.vsan_expansion.readers import live
    c = ready(tmp_path)
    c.plan["base"].update(hostname="customer-host",domain="customer.example")
    calls = []
    def resolver(name,address):
        calls.append((name,address))
        return {"forward":[],"reverse":[],"consistent":False,"message":"本机解析不一致（提示）"}
    monkeypatch.setattr(live,"resolve_local",resolver)
    reader = LiveReader(Credentials("unreachable.invalid","fixture","fake"),connector=lambda **kw:pytest.fail("No VMware connection allowed"),disconnector=lambda si:None)
    reader.resolve_planned_dns(c.snapshot,c.plan)
    assert calls == [("customer-host.customer.example",c.plan["new_host"])]
    c.evaluate()
    dns = next(r for r in c.preparation() if r["id"] == "dns_records")
    assert "本机解析仅作提示，请在客户 DNS 验证" in dns["software_hint"] and not dns["satisfied"]
    c.verify_manual("dns_records","工程师","工程师乙")
    assert c.manual_states["dns_records"]["status"] == "manual"


def test_cli_fill_refresh_attest_execute_and_acceptance_fake_sdk(tmp_path,monkeypatch,capsys):
    from test_live_backend import FakeWorld
    from vstacklens.vsan_expansion.executor.live_backend import LiveBackend
    from vstacklens.vsan_expansion.executor.operations import WHITELIST
    from vstacklens.vsan_expansion.readers import certificates,live
    w = FakeWorld("vds")
    w.model.snapshot.origin["mode"] = "live"
    repo = Repository(tmp_path/"local")
    repo.save_allowed_vcenters(w.registry)
    def resolver(name,address):
        return {"forward":[address],"reverse":[name],"consistent":True,"message":"本机解析已完成（仅作提示）"}
    monkeypatch.setattr(live,"resolve_local",resolver)
    monkeypatch.setattr(commands,"resolve_local",resolver)
    monkeypatch.setattr(commands,"credentials",lambda *a:(w.backend.credentials,"fake"))
    monkeypatch.setattr(certificates,"read_certificate_fingerprint",lambda *a:w.plan["certificate_evidence"])
    class Reader(LiveReader):
        def read(self,*args): return w.model.read()
        def final_pings(self,*args): return w.pings(*args)
        def resolve_planned_dns(self,snapshot,plan):
            super().resolve_planned_dns(snapshot,plan)
            w.model.snapshot.put("new.dns_resolution",snapshot.get("new.dns_resolution"),"FakeSDK planned DNS observation")
            return snapshot
    path = tmp_path/"plan.json"
    commands.generate_plan(NS(vcenter=w.source.origin["vcenter"],user="fixture",cluster=w.plan["target"]["id"],new_host=w.plan["new_host"],output=str(path)),repository=repo,reader_factory=Reader)
    doc = read_json(path)
    for key,row in doc["plan"]["network"]["vmks"].items(): row["ip"] = w.plan["network"]["vmks"][key]["ip"]
    for row in doc["required_confirmations"]: row.update(confirmed=True,operator="客户甲",confirmation_party="客户")
    with pytest.raises(PermissionError,match="refresh-confirmations"):
        commands.approvals(doc,w.model.read(),doc["plan"])
    write_json(path,doc)
    assert commands.generate_plan(NS(refresh_confirmations=str(path),output=str(path))) == 0
    doc = read_json(path)
    rows = {r["code"]: r for r in doc["required_confirmations"]}
    assert not rows["MANUAL/address_availability"]["confirmed"]
    assert rows["MANUAL/dns_records"]["confirmed"]  # Service IP does not change the DNS record.
    for row in doc["required_confirmations"]:
        row.update(confirmed=row.get("tier")!=RECOMMENDED,operator="客户甲",confirmation_party="客户",note="客户核对")
    write_json(path,doc)
    def backend(credentials,snapshot,plan,**kwargs):
        w.plan,w.model.plan = deepcopy(plan),deepcopy(plan)
        answer = LiveBackend(credentials,snapshot,plan,w.registry,reader=Reader(credentials),handles=w.handles,new_password="fake",refresh=w.refresh,clock=w.clock,sleep=w.clock.sleep)
        w.backend = answer
        original = answer._invoke
        def dispatch(op,*args):
            w.pending = op
            return original(op,*args)
        answer._invoke = dispatch
        return answer
    assert commands.real_command(NS(command="execute",plan=str(path),record=None,stop_after=13,retry=False,continue_execution=False),repository=repo,reader_factory=Reader,backend_factory=backend) == 0
    record = next((repo.root/"executions").glob("*.json")).stem
    state = repo.load_execution_state(record)
    assert state["status"] == "waiting_exit"
    assert all(r["confirmation"]["label"] == "未确认（建议项）" for r in state["preparation_checklist"] if r.get("tier")==RECOMMENDED)
    assert commands.real_command(NS(command="exit-maintenance",plan=None,record=record),repository=repo,reader_factory=Reader,backend_factory=backend) == 0
    assert repo.load_execution_state(record)["status"] == "completed"
    assert all(row["method"] in WHITELIST for row in w.backend.log)
    assert "未确认（建议项）" in capsys.readouterr().out
