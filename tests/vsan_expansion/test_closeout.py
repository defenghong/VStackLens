"""Regression coverage for preparation and execution review, entirely offline."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from test_live_backend import FakeWorld
from test_live_repair1 import restore
from test_preparation import ready
from vstacklens.vsan_expansion.executor import commands, live_backend
from vstacklens.vsan_expansion.executor.fingerprints import configuration_fingerprint
from vstacklens.vsan_expansion.executor.network_review import NETWORK_CHANGE
from vstacklens.vsan_expansion.executor.operations import OperationError
from vstacklens.vsan_expansion.model import Snapshot
from vstacklens.vsan_expansion.planning import validate_plan
from vstacklens.vsan_expansion.planning.preparation import fqdn


def test_dns_probe_results_only_feed_the_mandatory_dns_item(tmp_path):
    controller = ready(tmp_path)
    failures = {"forward": [], "reverse": [], "consistent": False,
                "hostname": fqdn(controller.plan), "address": controller.plan["new_host"]}
    controller.snapshot.put("new.dns_resolution", failures, "离线解析失败")
    controller.evaluate()
    h11 = next(f for f in controller.findings if f.code == "H-11")
    assert h11.grade == "pass"
    assert not [f for f in controller.pending() if f.code == "H-11"]
    dns = next(row for row in controller.missing_preparation() if row["id"] == "dns_records")
    assert dns["why"] != dns["current"]
    assert "不一致或未能核实" in dns["software_hint"] and "仅作提示" in dns["software_hint"]
    controller.verify_manual("dns_records", "客户", "客户甲")
    controller.snapshot.failed("new.dns_resolution", ["离线"], "Unavailable")
    controller.evaluate()
    assert controller.manual_states["dns_records"]["operator"] == "客户甲"


def test_service_ip_preserves_management_confirmation_but_management_gateway_does_not(tmp_path):
    controller = ready(tmp_path)
    controller.verify_manual("management_network", "客户", "客户甲")
    controller.plan["network"]["vmks"]["vsan"]["ip"] = "198.18.30.45"
    controller.evaluate()
    assert controller.manual_states["management_network"]["operator"] == "客户甲"
    management = next(v for v in controller.snapshot.get("new.network")["vmks"] if "management" in v["roles"])
    management["gateway"] = "192.0.2.254"
    controller.evaluate()
    assert "management_network" not in controller.manual_states


@pytest.mark.parametrize("hostname,domain,expected", [
    ("-esxi", "example.test", "block"),
    ("esxi-", "example.test", "block"),
    ("esxi_04", "example.test", "block"),
    ("a" * 64, "example.test", "block"),
    ("esxi04", "bad..test", "block"),
    ("a" * 63, ".".join(["b" * 63] * 3), "block"),
    ("ESXI01", "example.test", "block"),
    ("ESXI01.example.test.", "", "block"),
    ("edge-04", "example.test", "pass"),
    ("a" * 63, ".".join(["b" * 63, "c" * 63, "d" * 61]), "pass"),
])
def test_planned_hostname_checks_dns_labels_full_length_and_incumbent_names(tmp_path, hostname, domain, expected):
    c = ready(tmp_path)
    c.plan["base"].update(hostname=hostname, domain=domain)
    finding = next(f for f in validate_plan(c.snapshot, c.plan) if f.code == "P-10")
    assert finding.grade == expected
    assert "地址规划" in finding.remedy


def test_first_plan_prints_dns_hint_and_cli_blank_operator_uses_settings(tmp_path, monkeypatch, capsys):
    controller = ready(tmp_path)
    controller.repository.save_operator("值班工程师")
    monkeypatch.setattr(commands, "credentials", lambda *args: (SimpleNamespace(), "fake-only"))
    monkeypatch.setattr("vstacklens.vsan_expansion.readers.certificates.read_certificate_fingerprint",
                        lambda *args: {"sha1": "AA:BB", "address": controller.plan["new_host"]})

    class Reader:
        def __init__(self, *args, **kwargs):
            pass

        def read(self, *args):
            return Snapshot.from_dict(controller.snapshot.to_dict())

        def resolve_planned_dns(self, snapshot, plan):
            snapshot.put("new.dns_resolution", {"consistent": False, "hostname": fqdn(plan),
                         "address": plan["new_host"], "forward": [], "reverse": []}, "离线 DNS 提示")

    args = SimpleNamespace(vcenter=controller.snapshot.origin["vcenter"], user="test", cluster=controller.plan["target"]["id"],
                           new_host=controller.plan["new_host"], output=str(tmp_path / "plan.json"))
    commands.generate_plan(args, repository=controller.repository, reader_factory=Reader)
    assert "本机解析仅作提示，请在客户 DNS 验证" in capsys.readouterr().out

    document = {"required_confirmations": []}
    commands.confirmation_document(document, controller.snapshot, controller.plan)
    for row in document["required_confirmations"]:
        row.update(confirmed=True, confirmation_party="客户", operator=" ")
    _, states, operator = commands.approvals(document, controller.snapshot, controller.plan, repository=controller.repository)
    assert operator == states["dns_records"]["operator"] == "值班工程师"
    assert "确认人：值班工程师（取自设置）" in capsys.readouterr().out
    row = next(r for r in document["required_confirmations"] if r["code"] == "MANUAL/dns_records")
    row["confirmed"] = 1
    with pytest.raises(PermissionError, match="必须确认"):
        commands.approvals(document, controller.snapshot, controller.plan, repository=controller.repository)
    row.update(confirmed=True, confirmation_party="")
    with pytest.raises(PermissionError, match="必须确认"):
        commands.approvals(document, controller.snapshot, controller.plan, repository=controller.repository)


def set_vsan_vlan(snapshot, vlan, sources=None):
    if sources is None:
        sources = ["new.network", *(f"host.{h}.network" for h in snapshot.get("cluster.host_ids", []))]
    for key in sources:
        network = snapshot.get(key, {})
        for switch in network.get("switches", []):
            for group in switch.get("portgroups", []):
                if group["name"] == "vSAN":
                    group["vlan"] = vlan
        for vmk in network.get("vmks", []):
            if "vsan" in vmk.get("roles", []):
                vmk["vlan"] = vlan


def vlan_world():
    world = FakeWorld("vds")
    for snapshot in (world.source, world.model.snapshot):
        set_vsan_vlan(snapshot, 0)
        for vmk in snapshot.get("vc.inventory")["vmks"]:
            if "vsan" in vmk.get("roles", []):
                vmk["vlan"] = 0
    world.plan["network"]["vmks"]["vsan"]["vlan"] = 0
    for switch in world.plan["network"]["switches"]:
        for group in switch["portgroups"]:
            if group["name"] == "vSAN":
                group["vlan"] = 0
    world.model.plan = deepcopy(world.plan)
    world.backend.plan = deepcopy(world.plan)
    world.backend._snapshot = Snapshot.from_dict(world.source.to_dict())
    world.backend.initial = Snapshot.from_dict(world.source.to_dict())
    engine = world.engine(stop_after=12)
    engine.run()
    assert engine.status == "paused" and engine.current_step == 13, engine.error
    return world, engine


def test_uniform_vlan_requires_specific_confirmation_then_resumes_after_restore(monkeypatch):
    world, engine = vlan_world()
    count = len(world.calls)
    set_vsan_vlan(world.model.snapshot, 10)
    engine.manual_continue()
    assert engine.status == "waiting_confirmation"
    changes = engine.state_changes()
    assert len(changes) == 1
    assert changes[0]["before"] == "0" and changes[0]["after"] == "10"
    assert {"esxi01", "esxi02", "esxi03", engine.plan["new_host"]} <= set(changes[0]["objects"])
    engine.reconfirm("离线工程师")
    assert [f.code for f in engine._pending(engine.final_findings)] == [NETWORK_CHANGE], engine.error
    assert engine.plan["network"]["vmks"]["vsan"]["vlan"] == 0
    assert len(world.calls) == count
    engine = restore(world, engine.report())
    answers = iter(["确认", "验收员", "已核对共用 vSAN 端口组"])
    monkeypatch.setattr("builtins.input", lambda prompt: next(answers))
    commands.confirm_pending_cli(engine)
    assert engine.status == "waiting_exit", engine.error
    assert engine.plan["network"]["vmks"]["vsan"]["vlan"] == world.backend.plan["network"]["vmks"]["vsan"]["vlan"] == 10
    update = next(event for event in engine.events if event["action"] == "已确认统一网络调整")
    assert update["approval"]["operator"] == "验收员"
    assert [call["method"] for call in world.calls[count:]] == ["VsanQueryVcClusterHealthSummary"]
    engine.exit_maintenance(confirm=True)
    assert engine.status == "completed"


@pytest.mark.parametrize("mismatch", ["candidate", "peers", "readback"])
def test_network_inconsistency_blocks_once_with_affected_codes(capsys, mismatch):
    world, engine = vlan_world()
    count = len(world.calls)
    if mismatch == "candidate":
        set_vsan_vlan(world.model.snapshot, 10, ["new.network"])
    elif mismatch == "peers":
        set_vsan_vlan(world.model.snapshot, 10, ["host.host-11.network", "new.network"])
    else:
        set_vsan_vlan(world.model.snapshot, 10)
        next(v for v in world.model.snapshot.get("new.network")["vmks"] if "vsan" in v["roles"])["vlan"] = 20
    engine.manual_continue()
    engine.reconfirm("离线工程师")
    assert engine.status == "blocked" and len(world.calls) == count
    blockers = [f for f in engine.final_findings if f.grade == "block"]
    assert [f.code for f in blockers] == [NETWORK_CHANGE]
    commands.print_checks(blockers)
    stdout = capsys.readouterr().out
    assert stdout.count("[阻断]") == 1 and "通过 0 项" not in stdout
    if mismatch == "candidate":
        assert stdout.count("0 → 10") == 1
        assert all(code in stdout for code in ("P-08", "J-07-network", "N-02/", "N-04/vsan"))


def test_fresh_vsan_change_invalidates_confirmation_before_health_write():
    world, engine = vlan_world()
    count = len(world.calls)
    set_vsan_vlan(world.model.snapshot, 10)
    engine.manual_continue()
    engine.reconfirm()
    set_vsan_vlan(world.model.snapshot, 20)
    engine.confirm_final(NETWORK_CHANGE, operator="验收员")
    assert engine.error["raw"] == "PlanOrStateChanged" and len(world.calls) == count
    assert engine.plan["network"]["vmks"]["vsan"]["vlan"] == 0
    assert NETWORK_CHANGE not in engine.final_confirmations


def test_reordered_inventory_and_vmk_roles_do_not_interrupt_execution():
    world, engine = vlan_world()
    network = world.model.snapshot.get("new.network")
    network["switches"].reverse()
    network["vmks"].reverse()
    # Service flags are a set. Test a vmk with two flags without changing it.
    for snapshot in (world.model.snapshot, engine._boundary_snapshot):
        vmk = next(v for v in snapshot.get("new.network")["vmks"] if "vsan" in v["roles"])
        vmk["roles"].append("provisioning")
        if snapshot is world.model.snapshot:
            vmk["roles"].reverse()
    engine._expected_state = engine._state_fingerprint(engine._boundary_snapshot)
    assert configuration_fingerprint(engine._boundary_snapshot) == configuration_fingerprint(world.model.snapshot)
    engine.manual_continue()
    assert engine.status == "waiting_exit" and not engine.state_changes()


def test_native_dns_readback_uses_one_broad_pre_read_and_preserves_drift_guard(monkeypatch):
    world = FakeWorld()
    engine = world.engine(stop_after=3)
    engine.run()
    backend = world.backend
    backend._refresh_hook = None
    scopes = []

    def broad_read(step):
        scopes.append(("full", step))
        return world.refresh(step, backend.read())

    def observed(key):
        scopes.append(key)
        return world.model.read().get(key)

    monkeypatch.setattr(backend, "_refresh_native", broad_read)
    monkeypatch.setattr(live_backend, "runtime", lambda host: observed("new.runtime"))
    monkeypatch.setattr(live_backend, "base", lambda host: observed("new.base"))
    changes = {key: world.plan["base"][key] for key in ("hostname", "domain", "dns_servers", "search_domains")}
    op = world.op("HostNetworkSystem.UpdateDnsConfig", 4, {"base": changes})
    backend.apply(op)
    assert scopes == [("full", 4), "new.runtime", "new.base"]
    assert backend.read().get("new.base")["hostname"] == changes["hostname"]

    world.model.snapshot.get("new.network")["vmks"][0]["mtu"] += 10
    count = len(world.calls)
    with pytest.raises(OperationError, match="LiveReadbackStateChanged"):
        backend.apply(op)
    assert len(world.calls) == count
