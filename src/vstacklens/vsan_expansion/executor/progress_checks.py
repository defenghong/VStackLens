"""Read-only stage-aware checks; expected effects never exempt other changes."""
from copy import deepcopy
from dataclasses import replace
import re

from ..checks import cluster_checks, host_checks
from ..checks.rules import license_cost
from ..model import Finding, Snapshot
from ..read_status import note_auxiliary_failures
from ..planning import network_template, validate_plan, verify_planned_network
from ..planning.planner import effective_switches, switch_values, portgroup_values
from ..readers.normalize import derived_health
from .network_review import coordinated_plan, network_finding


def step_done(steps, number):
    return steps[number - 1].get("status") in ("完成", "跳过")


def target_vsan_uuid(initial):
    values = {initial.get(f"host.{key}.vsan", {}).get("uuid") for key in initial.get("cluster.host_ids", [])}
    values.discard(None)
    values.discard("")
    return next(iter(values)) if len(values) == 1 else None


def membership_state(snapshot, initial):
    peer_ids = initial.get("cluster.host_ids", [])
    new = snapshot.get("new.vsan", {})
    node = new.get("status", {}).get("nodeUuid")
    baseline = set()
    for key in peer_ids:
        status = initial.get(f"host.{key}.vsan", {}).get("status", {})
        baseline.update(status.get("memberUuid", []))
        if status.get("nodeUuid"):
            baseline.add(status["nodeUuid"])
    expected = baseline | ({node} if node else set())
    missing, foreign = {}, {}
    for key in peer_ids:
        row = snapshot.get(f"host.{key}.vsan", {})
        members = row.get("status", {}).get("memberUuid")
        actual = set(members or [])
        if expected - actual:
            missing[key] = sorted(expected - actual)
        if actual - expected:
            foreign[key] = sorted(actual - expected)
    uuid = target_vsan_uuid(initial)
    ready = bool(peer_ids and baseline and node and uuid and new.get("enabled") is True and new.get("member") is True and new.get("uuid") == uuid and not missing and not foreign)
    return {"ready": ready, "node_uuid": node, "cluster_uuid": uuid, "expected_members": sorted(expected), "missing": missing, "foreign": foreign}


def stage_checks(snapshot, initial, plan, steps):
    projected = Snapshot.from_dict(snapshot.to_dict())
    peers = initial.get("cluster.host_ids", [])
    projected.put("cluster.host_ids", peers, "执行阶段使用扩容前的参考节点集合；本次新主机不与自身比较")
    results = {f.code: f for f in cluster_checks(snapshot)}
    results.update({f.code: f for f in host_checks(projected, network_template(projected, plan.get("template_host", "")))})
    results.update({f.code: f for f in validate_plan(projected, plan)})
    allowed_ids = set(peers)
    if step_done(steps, 11):
        allowed_ids.add(snapshot.get("new.ownership", {}).get("inventory_host_id"))
    if set(snapshot.get("cluster.host_ids", [])) != allowed_ids:
        results["J-cluster-members"] = Finding("J-cluster-members", "执行阶段节点集合", "block", "当前节点集合与原节点加本次新主机不符", "不额外增加或移除其他节点", "参考节点和网络探测基线已改变", "核对集群成员；恢复原集合后重新核查，否则新建扩容方案")
    def expected(code, text):
        f = results[code]
        results[code] = replace(f, grade="pass", unavailable=False, current=text, evidence={**f.evidence, "execution_stage": {"status":"ok", "sources":["已完成步骤及当前真实读回核实"], "value":text}})
    if step_done(steps, 3) and not step_done(steps, 14):
        if snapshot.get("new.runtime", {}).get("maintenance") is True:
            peer_check = next(f for f in cluster_checks(projected) if f.code == "C-03")
            results["C-03"] = replace(peer_check, current=peer_check.current + "；新主机处于维护模式是本次预期")
            filtered = Snapshot.from_dict(snapshot.to_dict())
            address = plan.get("new_host", "")
            host_id = snapshot.get("new.ownership", {}).get("inventory_host_id")
            issues = snapshot.get("cluster.ha", {}).get("issues")
            if issues is not None:
                kept = []
                for issue in issues:
                    message = str(issue)
                    is_new = any(re.search(r"(?<![\w.:-])" + re.escape(value) + r"(?![\w.:-])", message) for value in (address, host_id) if value)
                    normal_disabled = "ha agent" in message.lower() and "disabled" in message.lower()
                    if not (is_new and normal_disabled):
                        kept.append(issue)
                filtered.put("cluster.ha", {"issues": kept}, "仅排除本次新主机维护中 HA agent disabled；保留其他 HA 异常")
                results["C-14"] = next(f for f in cluster_checks(filtered) if f.code == "C-14")
        else:
            results["C-03"] = replace(results["C-03"], grade="block", current="已完成维护步骤，但新主机不再处于维护模式；请恢复并重新核查")
    if step_done(steps, 11):
        own, vsan = snapshot.get("new.ownership", {}), snapshot.get("new.vsan", {})
        same_target = own.get("owner") == "this" and own.get("location") == "target_cluster" and own.get("cluster_id") == plan["target"]["id"]
        same_vsan = bool(target_vsan_uuid(initial)) and vsan.get("uuid") == target_vsan_uuid(initial) and vsan.get("member") is True and vsan.get("enabled") is True
        if same_target:
            expected("H-02", "本次已移入目标集群，管理归属与已完成第 11 步一致")
        else:
            results["H-02"] = replace(results["H-02"], grade="block", current="新主机已离开本次目标集群或管理归属改变；不能继续本记录")
        if same_target and same_vsan:
            expected("H-04", "本次已加入目标 vSAN UUID，属于已完成步骤的预期结果")
            # An exactly accounted entitlement consumed by this join must not
            # be charged a second time. Unknown or changed licenses stay risky.
            before_license, after_license = (s.get("cluster.vsan_license", {}) for s in (initial, snapshot))
            cost = license_cost(before_license, initial.get("new.identity", {}))
            stable_license = lambda row: {k: v for k, v in row.items() if k not in ("used", "remaining")}
            numbers = [before_license.get("used"), after_license.get("used"), before_license.get("remaining"), after_license.get("remaining"), cost]
            if stable_license(before_license) == stable_license(after_license) and license_cost(after_license, snapshot.get("new.identity", {})) == cost and all(isinstance(v, (int, float)) for v in numbers) and cost > 0 and numbers[1] - numbers[0] == cost and numbers[2] >= cost and numbers[3] == numbers[2] - cost:
                licensed = Snapshot.from_dict(snapshot.to_dict())
                licensed.get("new.ownership")["vsan_already_licensed"] = True
                results["C-13"] = next(f for f in cluster_checks(licensed) if f.code == "C-13")
        else:
            results["H-04"] = replace(results["H-04"], grade="block", current="新主机不属于已确认的目标 vSAN UUID／成员身份未核实")
        membership = membership_state(snapshot, initial)
        recorded_node = Snapshot.from_dict(steps[10]["after"]).get("new.vsan", {}).get("status", {}).get("nodeUuid") if steps[10].get("after") else None
        if not membership["ready"] or not recorded_node or membership["node_uuid"] != recorded_node:
            results["J-11-membership"] = Finding("J-11-membership", "已加入成员核实", "block", "原节点成员列表未收敛、出现陌生成员／原成员丢失，或新节点 UUID 与第11步记录不一致", "原节点及本次新节点成员集合完整一致", "无法证明仍是本次已核实的 vSAN 成员集合", "在 vCenter 核对成员、网络分区和 vSAN UUID；恢复到已确认集合后用 --continue 再次核查", evidence={"membership": {"status": "ok", "value": membership, "sources": ["已完成第11步及当前逐节点成员读回"]}})
    elif step_done(steps, 2) and snapshot.get("new.ownership", {}).get("owner") == "this":
        own = snapshot.get("new.ownership", {})
        if own.get("location") == "standalone" or own.get("location") == initial.get("new.ownership", {}).get("location") and own.get("cluster_id") == initial.get("new.ownership", {}).get("cluster_id"):
            expected("H-02", "本次已登记／沿用原独立位置，与既定步骤一致")
    if step_done(steps, 7):
        switches_ok = True
        for desired in effective_switches(plan):
            desired = deepcopy(desired)
            desired["uplinks"] = [{"name": u.get("name"), "nic": u.get("selected_nic"), "role": u.get("role")} for u in plan.get("network", {}).get("uplinks", []) if u.get("switch") == desired["name"]]
            actual = next((sw for sw in snapshot.get("new.network", {}).get("switches", []) if sw.get("name") == desired["name"]), {})
            switches_ok &= bool(actual) and switch_values(actual) == switch_values(desired)
            for pg in desired.get("portgroups", []):
                current = next((p for p in actual.get("portgroups", []) if p.get("name") == pg["name"]), {})
                switches_ok &= bool(current) and portgroup_values(current, actual) == portgroup_values(pg, desired)
        if not switches_ok:
            results["J-07-network"] = Finding("J-07-network", "已配置交换机读回", "block", "已完成第7步的交换机、端口组或上联缺失／与方案不符", "已完成步骤的配置仍与方案一致", "不能依赖已被改动的网络继续入集群或建组", "恢复方案中的交换机、端口组及上联后重新核查；软件不覆盖未知修改")
        network_findings = verify_planned_network(projected, plan) if step_done(steps, 8) else []
        if not step_done(steps, 9):
            # Step 7 owns planned switches/ports/uplinks; step 8 owns service
            # vmks. Management migration remains the later manual step 9.
            keys = {"N-01/" + sw["name"] for sw in effective_switches(plan)}
            keys.update("N-02/" + sw["name"] + "/" + pg["name"] for sw in effective_switches(plan) for pg in sw.get("portgroups", []))
            keys.update("N-03/" + u["slot"] for u in plan.get("network", {}).get("uplinks", []))
            network_findings = [f for f in network_findings if f.code in keys or step_done(steps, 8) and f.code.startswith("N-04/") and "/management/" not in f.code]
        results.update({f.code: f for f in network_findings})
        if switches_ok and results["P-08"].grade != "block" and not any(f.grade == "block" for f in network_findings):
            expected("P-08", "本次已配置／核对的交换机、端口组及实际 vmk 与方案一致；不重复配置")
    if step_done(steps, 12):
        actual = snapshot.get("new.disk_groups", [])
        planned = plan.get("disk_groups", [])
        def group_ids(g):
            return g.get("cache", {}).get("id"), sorted(d["id"] for d in g.get("capacity", []))
        expected_ids = [(g["cache"], sorted(g["capacity"])) for g in planned]
        if len(actual) == len(planned) and all(group_ids(g) in expected_ids for g in actual):
            expected("H-09", "本次磁盘组已创建，缓存／容量设备标识与确认方案一致")
            expected("P-05", "本次已创建的磁盘组与方案一致；已认领是预期结果")
    elif step_done(steps, 11) and same_target and same_vsan and snapshot.known("new.disk_groups") and snapshot.get("new.disk_groups") == []:
        # Only this known new host may have zero physical health rows before
        # disk-group creation. Preflight and post-creation policy stay unchanged.
        identity = snapshot.get("new.identity", {})
        canonical = lambda value: str(value or "").strip().casefold().rstrip(".")
        aliases = {canonical(value) for value in (plan.get("new_host"), snapshot.origin.get("new_host"), identity.get("name"), identity.get("address"), own.get("inventory_host_id"))}
        ambiguous = {"", "localhost", "localhost.localdomain"}
        for peer in peers:
            row = snapshot.get(f"host.{peer}.identity", {})
            ambiguous.update(canonical(value) for value in (peer, row.get("name"), row.get("address")))
        aliases -= ambiguous
        raw = snapshot.get("cluster.cached_health_raw")
        if aliases and raw and "physicalDisksHealth" in raw:
            disk_health = derived_health(raw, expected_empty_disk_hosts=aliases)["disks"]
            if disk_health.get("expected_empty_host"):
                disk_view = Snapshot.from_dict(snapshot.to_dict())
                disk_view.put("cluster.disks", disk_health, "第11步已完成且建组前：仅本次新主机空磁盘健康行属于预期；保留其他未能读取及故障")
                results["C-08"] = next(f for f in cluster_checks(disk_view) if f.code == "C-08")
    return note_auxiliary_failures(snapshot, list(results.values()))


def review_stage(snapshot, initial, before, plan, steps):
    """Return the stage findings and a plan proposal that still needs approval."""
    baseline_findings = stage_checks(snapshot, initial, plan, steps)
    def network_block(finding):
        return finding.grade == "block" and (
            finding.code in ("P-08", "J-07-network") or finding.code.startswith(("N-01/", "N-02/", "N-03/", "N-04/"))
        )

    related = [f for f in baseline_findings if network_block(f)]
    proposal, reason = coordinated_plan(snapshot, before, initial.get("cluster.host_ids", []), plan)
    findings = stage_checks(snapshot, initial, proposal, steps) if proposal is not None else baseline_findings
    blocks = [f for f in findings if network_block(f)]
    if reason or blocks:
        reason = reason or "新主机的网络读回与已完成步骤要求不一致。"
        affected = blocks or related
        if proposal is None and not blocks:
            affected = [f for f in findings if f.code == "P-04"]
        finding = network_finding(snapshot, before, affected, reason=reason, blocking=True)
        return [f for f in findings if not network_block(f)] + [finding], None
    if proposal is not None:
        finding = network_finding(snapshot, before, related, reason="现有节点一致，且新主机已配置部分与调整后的值一致。")
        return [*findings, finding], proposal
    return findings, None
