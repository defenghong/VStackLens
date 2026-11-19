from __future__ import annotations

from collections import defaultdict
from copy import deepcopy

from vstacklens.deep.contracts import DeepDataset
from vstacklens.deep.network_drift import network_drift_records
from vstacklens.deep.uplink_redundancy import review_zero_uplinks
from vstacklens.deep.vm_hardware import below_baseline, version_number


def deduplicate_network_differences(differences: list[dict], host_signatures: list[dict] | None = None) -> list[dict]:
    aliases = defaultdict(set)
    for host in host_signatures or []:
        for key in (host.get("signature") or {}).get("portgroups", {}):
            aliases[(host.get("cluster_id"), key.rsplit("/", 1)[-1])].add(key)
    for row in differences:
        if row.get("network_type") == "portgroups":
            key = str(row.get("network_key") or "")
            aliases[(row.get("cluster_id"), key.rsplit("/", 1)[-1])].add(key)
    groups = {}
    membership_hosts = {
        (row.get("cluster_id"), row.get("network_key")): tuple(sorted(row.get("host_ids", [])))
        for row in differences if row.get("network_type") == "portgroups" and row.get("property") == "membership"
    }
    for original in differences:
        row = deepcopy(original)
        cluster, kind, key = row.get("cluster_id"), row.get("network_type"), row.get("network_key")
        if kind == "vmkernel_nics":
            candidates = aliases.get((cluster, key), set())
            if len(candidates) == 1:
                candidate = next(iter(candidates))
                expected_hosts = membership_hosts.get((cluster, candidate))
                hosts = tuple(sorted(row.get("host_ids", [])))
                if row.get("property") != "membership" or expected_hosts is None or expected_hosts == hosts:
                    kind, key = "portgroups", candidate
        # Membership with a contradictory host set cannot be the same observation at another layer.
        identity = (cluster, kind, key)
        if identity not in groups:
            groups[identity] = {**row, "related_layers": [deepcopy(original)], "properties": [row.get("property")]}
        else:
            groups[identity]["related_layers"].append(deepcopy(original))
            groups[identity]["properties"] = sorted(set([*groups[identity]["properties"], row.get("property")]))
    return list(groups.values())


def normalize_configuration_inputs(dataset: DeepDataset, thresholds=None, *, rule_ids=None):
    from vstacklens.deep.config_grades import configuration_grades, numeric
    from vstacklens.deep.policies import default_threshold_registry
    from vstacklens.deep.uplink_redundancy import current_link_records

    thresholds = thresholds if thresholds is not None else default_threshold_registry()
    copy = dataset.model_copy(deep=True)
    supplemental = []
    signatures = {
        row["host_id"]: row.get("signature") or {}
        for original in dataset.records if original.metadata.get("rule_id") == "NET-DEEP-004" and isinstance(original.value, dict)
        for row in original.value.get("host_signatures") or [] if row.get("host_id")
    }
    vmkernels = {
        original.entity.stable_id: original.value.get("vmkernel")
        for original in dataset.records
        if original.selector.get("inventory_kind") == "knowledge_host" and isinstance(original.value, dict)
    }
    uplink_notes = []
    network_notes = []
    network_excluded = []
    network_replacements = {}
    for index, original in enumerate(dataset.records):
        rule = original.metadata.get("rule_id")
        if rule not in {"STO-DEEP-003", "VM-DEEP-004", "NET-DEEP-004", "NET-DEEP-003"}:
            continue
        record = original.model_copy(deep=True)
        if rule == "STO-DEEP-003":
            if not isinstance(record.value, dict) or record.value.get("shared_scope_verified"):
                continue
            if not record.value.get("target_luns"):
                continue
            record.value["unverified_original_issues"] = record.value.get("issues", [])
            record.value["issues"] = []
            record.value["unclassified_luns"] = record.value.get("target_luns", [])
            record.value["shared_scope_unconfirmed"] = True
            record.finding = False
            record.window.completeness = 0
            record.metadata.update(coverage_complete=False, not_applicable=False)
            record.summary = "现有资料缺少设备类型、本地属性或共享映射，无法确认共享块设备范围。"
        elif rule == "VM-DEEP-004":
            baseline = record.metadata.get("hardware_baseline") or {}
            if not baseline:
                minimum = dataset.manifest.target.get("minimum_vm_hardware_version")
                baseline = {"required_version": minimum, "baseline_available": version_number(minimum) is not None,
                            "baseline_source": "环境规定最低版本" if minimum else "未取得适用基线"}
            record.metadata["hardware_baseline"] = baseline
            record.metadata["not_applicable"] = False
            record.finding = below_baseline(record.value, baseline)
            if not baseline.get("baseline_available") or version_number(record.value) is None:
                record.window.completeness = 0
                record.metadata["coverage_complete"] = False
                record.summary = "未取得适用的主机推荐版本或环境最低版本，不能按数量最多的版本判断。"
            else:
                record.summary = f"虚拟硬件版本为 {record.value}，适用最低基线为 {baseline['required_version']}。"
        elif rule == "NET-DEEP-003":
            host = record.entity.stable_id
            reviewed = review_zero_uplinks(record, signatures.get(host, {}), vmkernels.get(host))
            if reviewed is None:
                continue
            selected, unwired, unknown = reviewed
            record.value.update(single_or_zero_uplink_switches=selected, unwired_switches=unwired, unknown_service_switches=unknown)
            record.finding = bool(selected)
            if unknown:
                record.metadata["coverage_complete"] = False
            record.summary = f"有 {len(selected):,} 个在本项范围内的交换机少于 2 条物理上联。"
            if unwired or unknown:
                uplink_notes.append({"host": record.entity.display_ref, "input_pointer": original.raw_pointer, "unwired": unwired, "unknown": unknown})
        else:
            if not isinstance(record.value, dict):
                if not record.finding:
                    continue
                record.value = {}
            original_rows = record.value.get("differences") or []
            rows = original_rows if any("related_layers" in row for row in original_rows) else (
                deduplicate_network_differences(original_rows, record.value.get("host_signatures"))
            )
            record.value.setdefault("comparison", {}).setdefault("raw_difference_count", len(original_rows))
            derived, unresolved, excluded = network_drift_records(dataset, record, rows)
            if derived:
                network_replacements[index] = derived
                supplemental.extend(derived)
            if unresolved:
                network_notes.extend({**item, "input_pointer": original.raw_pointer} for item in unresolved)
            if excluded:
                network_excluded.extend({**item, "input_pointer": original.raw_pointer} for item in excluded)
            continue
        record.record_id += "-scope-reviewed"
        record.raw_pointer = f"derived/config.ndjson#{record.record_id}"
        record.metadata.update(analysis_normalized=True, input_pointers=[original.raw_pointer])
        copy.records[index] = record
        supplemental.append(record)
    if uplink_notes:
        copy.collection_log.append({"action": "analysis.uplink_usage", "status": "ok", "hosts": uplink_notes})
    reviewed = []
    has_assigned_license_records = any(
        record.metadata.get("rule_id") == "SEC-DEEP-004" and isinstance(record.value, dict)
        and "assignment_status" in record.value for record in copy.records
    )
    vsan_datastores = {
        record.entity.stable_id for record in copy.records
        if record.metadata.get("rule_id") == "VSAN-DEEP-001" and (percent := numeric(record.value)) is not None and 0 <= percent <= 100
        and not record.metadata.get("conflict")
    } if (rule_ids is None or "VSAN-DEEP-001" in rule_ids) and not dataset.capability.missing(["vsan"]) else set()
    for index, record in enumerate(copy.records):
        if index in network_replacements:
            reviewed.extend(network_replacements[index])
            continue
        if (has_assigned_license_records and record.metadata.get("rule_id") == "SEC-DEEP-004"
                and isinstance(record.value, dict) and "assignment_status" not in record.value):
            continue
        if record.metadata.get("rule_id") == "STO-DEEP-004" and record.entity.stable_id in vsan_datastores:
            continue
        graded = configuration_grades(record, thresholds) if rule_ids is None or record.metadata.get("rule_id") in rule_ids else None
        reviewed.extend(graded if graded is not None else [record])
        if graded:
            supplemental.extend(graded)
    copy.records = reviewed
    if rule_ids is None or "NET-DEEP-005" in rule_ids:
        links = list(current_link_records(dataset))
        copy.records.extend(links)
        supplemental.extend(links)
    if network_notes or network_excluded:
        copy.collection_log.append({
            "action": "analysis.network_comparison", "status": "partial" if network_notes else "ok",
            "unconfirmed": network_notes, "excluded": network_excluded,
        })
    return copy, supplemental
