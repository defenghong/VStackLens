"""Exclude VMware-owned appliances from the two Guest OS review rules only."""
from __future__ import annotations

from collections import Counter
from vstacklens.deep.host_preflight import field
from vstacklens.inventory.system_vm import SYSTEM_VM_EXTENSIONS, classify_system_vm
from vstacklens.inventory.vm_roles import capture_vm_identity


_UNREAD_GUEST = object()


def vm_identity(vm, *, guest=_UNREAD_GUEST):
    if guest is _UNREAD_GUEST:
        guest = field(vm, "guest")
    return {
        **capture_vm_identity(vm),
        "guest_ip": field(guest, "ipAddress"),
        "guest_hostname": field(guest, "hostName"),
    }


def system_vm_reason(name, identity, *, vcenter_ref=None):
    return classify_system_vm(name, identity, vcenter_addresses=(vcenter_ref,)).reason


def prepare_guest_os_inputs(dataset):
    excluded = []
    vcenter_ref = dataset.manifest.target.get("vcenter_ref")
    for record in dataset.records:
        if record.metadata.get("rule_id") not in {"VM-DEEP-007", "VM-DEEP-008"}:
            continue
        reason = system_vm_reason(record.entity.display_ref, record.metadata.get("vm_identity") or {}, vcenter_ref=vcenter_ref)
        if reason:
            excluded.append((record, reason))
    if not excluded:
        return dataset
    identifiers = {record.record_id for record, _ in excluded}
    log = {
        "action": "analysis.system_vm_guest_os_exclusions", "status": "ok",
        "excluded_vm_count": len({record.entity.stable_id for record, _ in excluded}),
        "excluded_by_rule": dict(Counter(record.metadata["rule_id"] for record, _ in excluded)),
        "objects": [{"id": record.entity.stable_id, "name": record.entity.display_ref,
                     "rule_id": record.metadata["rule_id"], "reason": reason,
                     "input_pointer": record.raw_pointer} for record, reason in excluded],
    }
    return dataset.model_copy(update={
        "records": [record for record in dataset.records if record.record_id not in identifiers],
        "collection_log": [*dataset.collection_log, log],
    })
