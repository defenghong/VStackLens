"""Build customer network comparisons only from named, verifiable observations."""
from __future__ import annotations

import hashlib
from collections import defaultdict

from vstacklens.deep.contracts import DeepEntity, DeepOccurrence
from vstacklens.deep.kb_inventory import InventoryFacts
from vstacklens.deep.uplink_redundancy import distributed_names


NETWORK_KINDS = {
    "portgroups": "端口组", "vmkernel_nics": "VMkernel",
    "vswitches": "标准交换机", "proxy_switches": "分布式交换机",
}
POLICIES = {
    "loadbalance_srcid": "按源端口", "loadbalance_ip": "按 IP 哈希",
    "loadbalance_srcmac": "按源 MAC", "loadbalance_loadbased": "按物理网卡负载",
    "failover_explicit": "按显式故障切换顺序",
}
TEAMING_FIELDS = {
    "active_uplink_count": "活动上联数", "standby_uplink_count": "备用上联数",
    "notify_switches": "通知交换机", "rolling_order": "故障恢复后回切", "reverse_policy": "反向策略",
    "checkBeacon": "信标探测", "checkDuplex": "检查双工", "checkErrorPercent": "检查错误率",
    "checkStatus": "检查链路状态", "checkSpeed": "速率检查", "speed": "速率",
    "fullDuplex": "全双工", "percentage": "错误率阈值",
}


def _network_name(row, names):
    kind = row.get("network_type")
    key = str(row.get("network_key") or "").strip()
    if not key or kind not in NETWORK_KINDS:
        return ""
    if kind == "proxy_switches":
        key = names.get(key.casefold(), "")
    return f"{key}（{NETWORK_KINDS[kind]}）" if key else ""


def _value(field, value):
    if field in {"mtu", "vlan_id"} and type(value) is int:
        return f"{'MTU' if field == 'mtu' else 'VLAN'} {value}"
    if field == "mtu_values" and isinstance(value, list) and value and all(type(number) is int for number in value):
        return "MTU " + "、".join(map(str, value))
    if field == "membership" and type(value) is bool:
        return "已配置" if value else "未配置"
    return ""


def _teaming_values(value):
    if not isinstance(value, dict):
        return {}
    result = {}
    if policy := POLICIES.get(str(value.get("policy", "")).casefold()):
        result["policy"] = "策略为" + policy
    criteria = value.get("failure_criteria")
    fields = {**value, **criteria} if isinstance(criteria, dict) else value
    for key, label in TEAMING_FIELDS.items():
        measured = fields.get(key)
        if type(measured) is bool:
            result[key] = label + ("开启" if measured else "关闭")
        elif type(measured) is int:
            result[key] = f"{label} {measured}"
        elif key == "checkSpeed" and isinstance(measured, str) and measured in {"minimum", "exact"}:
            result[key] = label + ("要求达到最低速率" if measured == "minimum" else "要求固定速率")
    return result


def _observations(row, signatures):
    property_name = row.get("property")
    if property_name != "membership":
        return [(item.get("host_id"), item.get("value")) for item in row.get("observations") or () if isinstance(item, dict)]
    kind, key = row.get("network_type"), row.get("network_key")
    if not key or not signatures or not all(isinstance(signature.get(kind), dict) for signature in signatures.values()):
        return []
    present = {host for host, signature in signatures.items() if key in signature[kind]}
    if present != set(row.get("host_ids") or ()) or len(signatures) != row.get("cluster_host_count"):
        return []
    return [(host, host in present) for host in signatures]


def _comparison_rows(row, signatures, inventory):
    property_name = row.get("property")
    observed = _observations(row, signatures)
    hosts = [inventory.host(identifier) for identifier, _ in observed]
    if len(hosts) < 2 or any(not host or not host.display_ref for host in hosts) or len({host.stable_id for host in hosts}) != len(hosts):
        return []
    if property_name == "teaming":
        values = [_teaming_values(value) for _, value in observed]
        common = set(values[0]).intersection(*(value.keys() for value in values[1:]))
        changed = [key for key in sorted(common) if len({value[key] for value in values}) > 1]
        text = ["网卡绑定：" + "、".join(value[key] for key in changed) if changed else "" for value in values]
    else:
        text = [_value(property_name, value) for _, value in observed]
    if any(not value for value in text) or len(set(text)) < 2:
        return []
    return [f"{host.display_ref}：{value}" for host, value in zip(hosts, text, strict=True)]


NETWORK_FINDING_COPY = {
    "portgroup": (
        "集群内主机缺少虚拟机端口组", "P3",
        "虚拟机迁移或由 HA 重启到没有该端口组的主机后会失去网络连接。",
        "在缺少的主机上补建同名、同 VLAN 的端口组，或改用分布式交换机。",
    ),
    "management": (
        "集群内主机管理网络不一致", "P3",
        "缺少管理网络绑定的主机会影响 vCenter 对主机的管理连接。",
        "核对各主机的 VMkernel 管理服务绑定和管理网络连通性。",
    ),
    "vmotion": (
        "集群内主机 vMotion 网络不一致", "P3",
        "缺少 vMotion 网络的主机无法迁入或迁出虚拟机，进入维护模式时虚拟机无法迁走。",
        "在缺少绑定的主机上核对 vMotion VMkernel 接口和迁移网络连通性。",
    ),
    "vsan": (
        "集群内主机 vSAN 网络不一致", "P2",
        "缺少 vSAN 网络绑定的主机无法正常参与集群的 vSAN 存储通信。",
        "核对缺少绑定的主机上的 vSAN VMkernel 接口、上联和存储网络连通性。",
    ),
}
SERVICE_NAMES = {"management": "管理", "vmotion": "vMotion", "vsan": "vSAN"}


def _legacy_binding_states(dataset):
    states = defaultdict(lambda: defaultdict(set))
    for record in dataset.records:
        value = record.value
        if not isinstance(value, dict):
            continue
        host = record.entity.stable_id
        if record.selector.get("inventory_kind") == "knowledge_host":
            if type(value.get("vsan_vmk_missing")) is bool:
                states[host]["vsan"].add(not value["vsan_vmk_missing"])
            vmkernel = value.get("vmkernel")
            services = vmkernel.values() if isinstance(vmkernel, dict) else ()
        elif record.metadata.get("rule_id") == "NET-DEEP-003":
            services = (switch.get("services") or () for switch in value.get("uplink_switches") or ())
        else:
            continue
        for roles in services:
            for role in roles or ():
                if str(role).casefold() in SERVICE_NAMES:
                    states[host][str(role).casefold()].add(True)
    return states


def _binding_state(host, role, legacy):
    current = host.get("vmkernel_bindings") or {}
    if isinstance(current.get(role), list):
        return bool(current[role])
    known = legacy.get(host["host_id"], {}).get(role, set())
    return next(iter(known)) if len(known) == 1 else None


def _vsan_enabled(cluster_id, scope, dataset):
    value = scope.get("vsan_enabled")
    if type(value) is bool:
        return value, "采集时集群 vSAN 配置"
    if "vsan_enabled" not in scope and any(
        row.kind == "vsan_health" and row.entity.stable_id == cluster_id and isinstance(row.value, dict)
        and row.value.get("status") == "not_applicable" for row in dataset.records
    ):
        return False, "保存的集群 vSAN 健康检查为不适用"
    return None, "集群 vSAN 启用状态资料不足"


def _membership_scope(group, row, hosts, inventory):
    if row.get("network_type") == "vmkernel_nics" or any(
        layer.get("network_type") == "vmkernel_nics" for layer in group.get("related_layers") or ()
    ):
        return "vmkernel"
    if row.get("network_type") != "portgroups":
        return "ignored"
    key = str(row.get("network_key") or "")
    portgroup = key.split("/", 1)[-1]
    present = [host for host in hosts if host["host_id"] in (row.get("host_ids") or ())]
    if not key or not present:
        return "unknown"
    complete = True
    for host in present:
        configured = host.get("vmkernel_portgroups")
        if isinstance(configured, list):
            if key in configured:
                return "vmkernel"
            continue
        signature = host.get("signature") or {}
        vmks = signature.get("vmkernel_nics")
        devices = inventory.host_facts.get(host["host_id"], {}).get("vmkernel")
        if isinstance(vmks, dict) and portgroup in vmks:
            return "vmkernel"
        complete &= isinstance(devices, dict) and bool(devices) and isinstance(vmks, dict) and len(devices) == len(vmks)
    return "portgroup" if complete else "unknown"


def _named_members(observations, inventory):
    hosts = [(inventory.host(identifier), value) for identifier, value in observations]
    if not hosts or any(not host or not host.display_ref or type(value) is not bool for host, value in hosts):
        return []
    if len({host.display_ref for host, _ in hosts}) != len(hosts) or {value for _, value in hosts} != {True, False}:
        return []
    present = "、".join(sorted(host.display_ref for host, value in hosts if value))
    absent = "、".join(sorted(host.display_ref for host, value in hosts if not value))
    return [f"已配置：{present}", f"缺少配置：{absent}"]


def _drift_record(source, cluster, network, identity, kind, details, group, *, carries_vsan=False):
    key = f"{cluster.stable_id}|{kind}|{identity}"
    digest = hashlib.sha256(key.encode()).hexdigest()[:20]
    entity = DeepEntity(type="Network", stable_id=f"network:{digest}", display_ref=network)
    occurrence = DeepOccurrence(entity=entity, host=cluster, object_name=network, comparison_rows=list(dict.fromkeys(details)))
    record_id = f"{source.record_id}-network-{digest}"
    return source.model_copy(update={
        "entity": entity, "record_id": record_id, "finding": True,
        "value": {
            "comparison": {"difference_count": 1}, "differences": [group],
            "drift_occurrence": occurrence.model_dump(mode="json"), "drift_kind": kind, "carries_vsan": carries_vsan,
        },
        "summary": "这个网络在同集群主机上的配置存在已核实的差异。",
        "raw_pointer": f"derived/config.ndjson#{record_id}",
        "metadata": {
            **source.metadata, "analysis_normalized": True, "input_pointers": [source.raw_pointer],
            "not_applicable": False,
        },
    })


def _service_comparisons(source, dataset, inventory, hosts_by_cluster, kernel_clusters):
    records, unresolved, suppressed = [], [], []
    legacy = _legacy_binding_states(dataset)
    scopes = source.value.get("cluster_scope") or {}
    for cluster_id, hosts in hosts_by_cluster.items():
        explicit = any("vmkernel_bindings" in host for host in hosts)
        if cluster_id not in kernel_clusters and not explicit:
            continue
        scope = scopes.get(cluster_id, {})
        expected = scope.get("host_count")
        if len(hosts) < 2 and (type(expected) is not int or expected < 2):
            continue
        cluster = inventory.clusters.get(cluster_id)
        unique = len({host["host_id"] for host in hosts}) == len(hosts)
        complete_scope = unique and (expected == len(hosts) if type(expected) is int else not explicit)
        enabled, basis = _vsan_enabled(cluster_id, scope, dataset)
        for role, label in SERVICE_NAMES.items():
            observed = [(host["host_id"], _binding_state(host, role, legacy)) for host in hosts]
            values = {value for _, value in observed}
            note = {"cluster_id": cluster_id, "service": label, "binding_states": dict(observed)}
            if role == "vsan" and enabled is False:
                if True in values and values != {True}:
                    suppressed.append({**note, "reason": "集群未启用 vSAN，不计入", "basis": basis})
                continue
            if not complete_scope or None in values:
                unresolved.append({**note, "reason": f"{label}服务绑定或集群主机范围资料不足"})
                continue
            if values != {True, False}:
                continue
            if role == "vsan" and enabled is None:
                unresolved.append({**note, "reason": basis})
                continue
            details = _named_members(observed, inventory) if cluster and cluster.display_ref else []
            if not details:
                unresolved.append({**note, "reason": f"{label}服务差异缺少集群或主机名称"})
                continue
            records.append(_drift_record(source, cluster, f"{label}（VMkernel 服务）", role, role, details, note))
    return records, unresolved, suppressed


def network_drift_records(dataset, source, groups):
    inventory = InventoryFacts(dataset)
    names = distributed_names(dataset)
    signatures = defaultdict(dict)
    hosts_by_cluster = defaultdict(list)
    vsan_switches = defaultdict(set)
    for record in dataset.records:
        value = record.value
        if record.metadata.get("rule_id") == "NET-DEEP-003" and isinstance(value, dict):
            vsan_switches[record.entity.stable_id].update(
                str(switch["key"]).casefold() for switch in value.get("uplink_switches") or ()
                if switch.get("key") and "vsan" in (switch.get("services") or ())
            )
    for row in source.value.get("host_signatures") or ():
        cluster_id, host_id = row.get("cluster_id"), row.get("host_id")
        if cluster_id and host_id:
            hosts_by_cluster[cluster_id].append(row)
            if isinstance(row.get("signature"), dict):
                signatures[cluster_id][host_id] = row["signature"]

    records, unresolved, suppressed = [], [], []
    kernel_clusters = set()
    scopes = source.value.get("cluster_scope") or {}
    vsan_enabled = {
        cluster_id: _vsan_enabled(cluster_id, scopes.get(cluster_id, {}), dataset)[0]
        for cluster_id in {group.get("cluster_id") for group in groups}
    }
    for group in groups:
        cluster_id = group.get("cluster_id")
        cluster = inventory.clusters.get(cluster_id)
        network = _network_name(group, names)
        comparisons = defaultdict(list)
        missing = []
        for row in group.get("related_layers") or (group,):
            kind = "values"
            if row.get("property") == "membership":
                kind = _membership_scope(group, row, hosts_by_cluster[cluster_id], inventory)
                if kind == "vmkernel":
                    kernel_clusters.add(cluster_id)
                    suppressed.append({"cluster_id": cluster_id, "network_key": row.get("network_key"),
                                       "reason": "VMkernel 接口按服务绑定比较，端口组名称差异不计入"})
                    continue
                if kind == "ignored":
                    suppressed.append({"cluster_id": cluster_id, "network_key": row.get("network_key"),
                                       "reason": "交换机存在性不作为 MTU、VLAN 或网卡绑定取值差异"})
                    continue
            detail = []
            if cluster and cluster.display_ref and network:
                if kind == "portgroup":
                    detail = _named_members(_observations(row, signatures[cluster_id]), inventory)
                elif kind == "values":
                    detail = _comparison_rows(row, signatures[cluster_id], inventory)
            if detail:
                comparisons[kind].extend(detail)
            else:
                missing.append({key: row.get(key) for key in ("network_key", "network_type", "property")})
        if missing:
            unresolved.append({"cluster_id": cluster_id, "network_key": group.get("network_key"),
                               "layers": missing, "reason": "网络、对象或逐主机取值资料不足"})
        for kind, details in comparisons.items():
            identity = f"{group.get('network_type')}|{group.get('network_key')}"
            network_key = str(group.get("network_key") or "").casefold()
            switch_group = group.get("network_type") in {"vswitches", "proxy_switches"}
            carries_vsan = kind == "values" and vsan_enabled[cluster_id] is not False and any(
                network_key in {str(key).casefold() for key in host.get("vsan_network_keys") or ()}
                or (switch_group and network_key in vsan_switches[host["host_id"]])
                for host in hosts_by_cluster[cluster_id]
            )
            records.append(_drift_record(source, cluster, network, identity, kind, details, group, carries_vsan=carries_vsan))

    services, service_missing, service_exclusions = _service_comparisons(source, dataset, inventory, hosts_by_cluster, kernel_clusters)
    records.extend(services)
    unresolved.extend(service_missing)
    suppressed.extend(service_exclusions)
    if not records and source.finding and not unresolved and not suppressed:
        unresolved.append({"reason": "保存的发现缺少逐主机差异记录"})
    if unresolved or (not records and suppressed):
        record_id = source.record_id + "-network-reviewed"
        summary = "网络、集群或逐主机取值资料不足。" if unresolved else "已按服务和用途复核网络配置。"
        window = source.window.model_copy(update={"completeness": 0}) if unresolved else source.window
        records.append(source.model_copy(update={
            "record_id": record_id, "finding": False, "window": window,
            "value": {**source.value, "differences": groups,
                      "comparison": {**source.value.get("comparison", {}), "difference_count": len(groups)}},
            "summary": summary, "raw_pointer": f"derived/config.ndjson#{record_id}",
            "metadata": {
                **source.metadata, "analysis_normalized": True, "input_pointers": [source.raw_pointer],
                "coverage_complete": not unresolved and source.metadata.get("coverage_complete", True),
            },
        }))
    return records, unresolved, suppressed
