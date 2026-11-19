import json
from pathlib import Path
from types import SimpleNamespace as NS

from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES, DeepAnalyzer
from vstacklens.deep.configuration import deduplicate_network_differences
from vstacklens.deep.contracts import DatasetRecord, DeepDataset
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.storage_scope import shared_identifiers, storage_path_evidence


def test_four_real_old_findings_are_reinterpreted_with_explicit_evidence_limits():
    root = Path(__file__).parent / "fixtures"
    dataset = DeepDataset.from_json(root / "deep_dataset_trend.json")
    records = json.loads((root / "deep_real_current_scope.json").read_text(encoding="utf-8"))
    dataset.records = [DatasetRecord.model_validate(value) for value in records.values()]
    dataset.manifest.parent_dataset_ids = []
    rules = tuple(rule for rule in BUILTIN_DEEP_RULES if rule.rule_id in records)
    result = DeepAnalyzer().analyze(dataset, rules=rules)
    assert not any(item.rule_id in {"STO-DEEP-003", "VM-DEEP-004"} for item in result.findings)
    for rule in ("STO-DEEP-003", "VM-DEEP-004"):
        assert next(item for item in result.rule_results if item.rule_id == rule).status == "INSUFFICIENT_DATA"
    ha = next(item for item in result.findings if item.rule_id == "CL-DEEP-004")
    assert ha.display_priority == "P2" and not ha.report_visible and ha.duplicates_standard
    assert not any(item.rule_id == "NET-DEEP-004" for item in result.findings)
    assert next(item for item in result.rule_results if item.rule_id == "NET-DEEP-004").status == "INSUFFICIENT_DATA"
    revised = next(item for item in result.supplemental_records if item.metadata.get("rule_id") == "NET-DEEP-004")
    assert revised.value["comparison"]["difference_count"] == 1
    assert revised.value["comparison"]["raw_difference_count"] == 2
    assert len(revised.value["differences"][0]["related_layers"]) == 2
    assert records["NET-DEEP-004"]["value"]["comparison"]["difference_count"] == 2


def storage_host(devices):
    return NS(config=NS(storageDevice=NS(
        scsiLun=devices,
        multipathInfo=NS(lun=[NS(key=f"mp-{device.key}", lun=device.key, path=[NS(pathState="active")])
                             for device in devices]),
    )))


def test_peripheral_local_usb_and_sd_are_excluded_by_properties_not_names():
    devices = [
        NS(key="backplane", canonicalName="naa-backplane", lunType="enclosure", localDisk=False, model="BP14G+"),
        NS(key="console", canonicalName="naa-console", lunType="processor", localDisk=False),
        NS(key="local", canonicalName="naa-local", lunType="disk", localDisk=True),
        NS(key="usb", canonicalName="naa-usb", lunType="disk", transport="usb"),
        NS(key="sd", canonicalName="naa-sd", lunType="disk", isSD=True),
        NS(key="shared", canonicalName="naa-shared", lunType="disk", localDisk=False, model="BP14G+"),
    ]
    host = storage_host(devices)
    shared = {device.canonicalName: ["人工样本明确提供共享 VMFS 映射"] for device in devices}
    result = storage_path_evidence(host, shared)
    assert result["local_lun_excluded_count"] == 5
    assert result["shared_block_lun_count"] == 1
    assert result["issues"][0]["device_properties"]["model"] == "BP14G+"
    assert all(item["device_properties"] for item in result["excluded_luns"])


def test_unknown_scope_is_not_a_problem_or_a_pass_and_real_shared_disk_is_evaluated():
    disk = NS(key="disk", canonicalName="naa-shared", lunType="disk", localDisk=False)
    first, second = storage_host([disk]), storage_host([disk])
    unknown = storage_path_evidence(first)
    assert not unknown["issues"] and not unknown["coverage_complete"]
    assert unknown["scope_status"] == "shared_scope_unconfirmed"
    shared = shared_identifiers([first, second], [])
    assert "多台主机" in shared["naa-shared"][0]
    known = storage_path_evidence(first, shared)
    assert known["issues"] and known["coverage_complete"]
    untyped = storage_path_evidence(storage_host([NS(key="untyped", lunType="unknown")]))
    assert not untyped["excluded_luns"] and untyped["unclassified_luns"]
    assert not untyped["coverage_complete"]


def test_network_ambiguous_names_or_opposite_host_membership_are_not_collapsed():
    base = {"cluster_id": "cluster", "property": "membership", "host_ids": ["host-a"]}
    port = {**base, "network_type": "portgroups", "network_key": "switch-a/VMkernel"}
    nic = {**base, "network_type": "vmkernel_nics", "network_key": "VMkernel"}
    assert len(deduplicate_network_differences([port, nic])) == 1
    assert len(deduplicate_network_differences([port, {**nic, "host_ids": ["host-b"]}])) == 2
    second_port = {**port, "network_key": "switch-b/VMkernel"}
    assert len(deduplicate_network_differences([port, second_port, nic])) == 3


def test_vm_hardware_uses_host_default_or_environment_minimum_and_never_majority():
    calls = []
    browser = NS(QueryConfigOption=lambda **kw: calls.append(kw) or NS(version="vmx-21"))
    host = NS(_moId="host-fixture", parent=NS(environmentBrowser=browser))
    vms = [NS(name=f"synthetic-{index}", config=NS(version=version), runtime=NS(host=host))
           for index, version in enumerate(["vmx-14"] * 4 + ["vmx-21"])]
    collector = PyVmomiDeepCollector("fixture", "u", "p")
    records = collector._vm_hidden_risk_records(vms, "synthetic", "2026-11-05T00:00:00Z")
    hardware = [item for item in records if item.metadata["rule_id"] == "VM-DEEP-004"]
    assert len(calls) == 1 and calls[0]["host"] is host
    assert all(item.finding for item in hardware[:4])
    assert not hardware[-1].finding
    assert hardware[-1].metadata["hardware_baseline"]["required_version"] == "vmx-21"
    minimum_only = NS(name="synthetic-minimum", config=NS(version="vmx-14"), runtime=NS())
    record = next(item for item in collector._vm_hidden_risk_records(
        [minimum_only], "synthetic", "2026-11-05T00:00:00Z", minimum_version="vmx-17",
    ) if item.metadata["rule_id"] == "VM-DEEP-004")
    assert record.finding and record.window.completeness == 1
