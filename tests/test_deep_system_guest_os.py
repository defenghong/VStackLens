from pathlib import Path
from types import SimpleNamespace as NS

from vstacklens.deep.contracts import DeepDataset
from vstacklens.deep.system_vms import SYSTEM_VM_EXTENSIONS, prepare_guest_os_inputs, system_vm_reason, vm_identity


def test_vmware_system_detection_uses_metadata_with_name_fallback():
    assert system_vm_reason("arbitrary", {"managed_by_extension": "com.vmware.vim.eam"})
    assert system_vm_reason("arbitrary", {"managed_by_extension": "com.vmware.wcp"})
    for name in ("vCLS-abc", "vCLS (1)", "VMware vCLS-abc", "SupervisorControlPlaneVM (1)", "avi-se-fixture"):
        assert system_vm_reason(name, {})
    for name in ("ONTAP-sim", "NAbox", "ActiveIQ", "customer-vcenter-app", "VCSA"):
        assert system_vm_reason(name, {}) is None
    identity = vm_identity(NS(config=NS(vAppConfig=NS(product=[NS(name="VMware vCenter Server", vendor="VMware")]))))
    assert system_vm_reason("different-name", identity) is None


def test_extensions_match_standard_inspection_and_metadata_takes_priority():
    assert set(SYSTEM_VM_EXTENSIONS) == {
        "com.vmware.vim.eam", "com.vmware.wcp", "com.vmware.vcenter.wcp", "com.vmware.nsx",
        "com.vmware.vshieldmanager", "com.vmware.avi", "com.avinetworks", "com.avi",
    }
    for extension in SYSTEM_VM_EXTENSIONS:
        assert system_vm_reason("renamed-guest", {"managed_by_extension": extension.upper() + ".product"})
    unknown_owner = {"managed_by_extension": "com.customer.app"}
    assert system_vm_reason("vCLS (1)", unknown_owner) == "vcls_name_fallback"
    assert system_vm_reason("vCLS-4c4c4544-0044-5810-8055-b7c04f4b4133", unknown_owner) == "vcls_name_fallback"
    assert system_vm_reason("vCLS-abc", unknown_owner) is None
    assert system_vm_reason("ordinary-guest", {"managed_by_extension": "com.vmware.nsx-mirror"}) is None
    identity = vm_identity(NS(config=NS(vAppConfig=NS(product=[NS(name="NSX-T Manager", vendor="VMware, Inc.")]))))
    assert system_vm_reason("another-name", identity) == "vmware_system_vapp_product"


def test_explicit_vcls_nsx_and_avi_identity_is_independent_of_vm_display_name():
    for config, expected in [
        (NS(managedBy=NS(extensionKey="VirtualCenter", type="vcls-entity")), "vcls_managed_type"),
        (NS(vAppConfig=NS(product=[NS(name="nsx-unified-appliance", vendor="VMware, Inc")])), "nsx_unified_vapp_product"),
        (NS(vAppConfig=NS(product=[NS(name="Avi Cloud Controller", vendor="Avi Networks, Inc.")])), "avi_controller_vapp_product"),
        (NS(vAppConfig=NS(product=[NS(name="Avi Service Engine", vendor="Avi Networks, Inc.")])), "avi_service_engine_captured_ownership"),
    ]:
        assert system_vm_reason("arbitrary", vm_identity(NS(config=config))) == expected
    wrong_vendor = {"vapp_products": [{"name": "nsx-unified-appliance", "vendor": "Other"}]}
    assert system_vm_reason("arbitrary", wrong_vendor) is None


def test_vcenter_guest_address_is_exact_and_reaches_both_os_rules():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.manifest.target["vcenter_ref"] = "VCenter.Example.Invalid."
    template = dataset.records[0]
    matching = vm_identity(NS(guest=NS(ipAddress="192.0.2.11", hostName="vcenter.example.invalid")))
    dataset.records = []
    for index, (rule, identity) in enumerate([
        ("VM-DEEP-007", matching), ("VM-DEEP-008", matching),
        ("VM-DEEP-008", {**matching, "guest_hostname": "vcenter.example.invalid.other"}),
    ]):
        record = template.model_copy(deep=True)
        record.record_id = f"os-{index}"
        record.entity.display_ref = "renamed guest"
        record.metadata.update(rule_id=rule, vm_identity=identity)
        dataset.records.append(record)
    result = prepare_guest_os_inputs(dataset)
    assert [record.record_id for record in result.records] == ["os-2"]
    assert {row["reason"] for row in result.collection_log[-1]["objects"]} == {"vcenter_guest_address"}
    assert system_vm_reason("renamed guest", matching, vcenter_ref="192.0.2.11") == "vcenter_guest_address"


def test_exclusions_are_internal_and_only_affect_guest_os_rules():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    template = dataset.records[0]
    dataset.records = []
    dataset.manifest.target["vcenter_ref"] = "vcsa.invalid"
    for index, rule in enumerate(("VM-DEEP-007", "VM-DEEP-008", "VM-DEEP-001")):
        record = template.model_copy(deep=True)
        record.record_id = f"synthetic-system-{index}"
        record.entity.display_ref = "VCSA"
        record.metadata["vm_identity"] = {"guest_hostname": "vcsa.invalid"}
        record.metadata["rule_id"] = rule
        dataset.records.append(record)
    result = prepare_guest_os_inputs(dataset)
    assert len(result.records) == 1 and result.records[0].metadata["rule_id"] == "VM-DEEP-001"
    assert result.collection_log[-1]["excluded_vm_count"] == 1
    assert result.collection_log[-1]["objects"][0]["reason"] == "vcenter_guest_address"
    assert result.collection_log[-1]["objects"][0]["name"] == "VCSA"
    assert len(dataset.records) == 3
