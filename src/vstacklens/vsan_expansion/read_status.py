"""Classification of full-read evidence and handling of unread observations."""
from __future__ import annotations

from dataclasses import replace

from .model import Finding, Snapshot

READ_FAILED = "ReadFailed"
RETRY_DELAY_SECONDS = 3
EXECUTION_EVIDENCE = (
    "vc.about", "cluster.identity", "new.connection", "new.identity",
    "new.runtime", "new.ownership", "new.base", "new.network", "new.vsan", "new.disks",
)

# Every observation outside this list is critical. In particular the license
# stock, peer and new-host assignments, and new-host boot evidence drive the plan.
AUXILIARY_READS = frozenset({
    "vc.product", "vc.time", "vc.evc_modes",
    "new.drivers", "new.neighbors", "new.time", "new.cpu_features", "new.dns_resolution",
    "cluster.policies", "cluster.vlcm", "cluster.alarms", "cluster.cached_health_raw",
    "cluster.health", "cluster.partition", "cluster.objects", "cluster.disks", "cluster.kms",
    "cluster.resync", "cluster.capacity", "cluster.ha", "cluster.vsan_license",
})
AUXILIARY_PEER_FIELDS = frozenset({"drivers", "boot_devices", "neighbors", "time", "disks"})

_AREAS = {
    "connection": "连接", "identity": "身份", "runtime": "运行状态", "base": "基础配置",
    "network": "网络配置", "disks": "磁盘", "disk_groups": "磁盘组",
    "drivers": "驱动与固件", "policies": "存储策略合规（PBM）", "alarms": "告警",
    "boot_devices": "启动设备", "neighbors": "物理网络邻居", "time": "系统时间",
    "esxi_license": "ESXi 许可分配", "vsan_license": "vSAN 许可",
}


class ReadFailure(RuntimeError):
    def __init__(self, issues: list[dict]):
        self.issues = issues
        details = "\n".join(f"未读到 {row['target']}的{row['area']}（{row['key']}）。{row['reason']}" for row in issues)
        super().__init__(f"读取失败：\n{details}\n请检查网络及账号权限后重新核查。")

    def to_error(self, **context):
        return {"raw": READ_FAILED, "explanation": str(self), "read_failures": self.issues, **context}


def read_issue(snapshot: Snapshot, key: str, reason: str) -> dict:
    if key.startswith("new."):
        target = "新主机 " + (snapshot.origin.get("new_host") or "（地址未读到）")
    elif key.startswith("host.") and key.count(".") >= 2:
        _, host_id, _ = key.split(".", 2)
        identity = snapshot.get(f"host.{host_id}.identity", {})
        target = "现有节点 " + (identity.get("name") or identity.get("address") or host_id)
    elif key.startswith("cluster."):
        target = "集群 " + (snapshot.get("cluster.identity", {}).get("name") or str(snapshot.origin.get("cluster") or ""))
    else:
        target = "vCenter " + (snapshot.origin.get("vcenter") or "")
    area = _AREAS.get(key.rsplit(".", 1)[-1], "读取项")
    return {"target": target.strip(), "area": area, "key": key, "reason": reason}


def is_critical_read(key: str) -> bool:
    if key in AUXILIARY_READS:
        return False
    parts = key.split(".")
    return not (len(parts) == 3 and parts[0] == "host" and bool(parts[1]) and parts[2] in AUXILIARY_PEER_FIELDS)


def critical_read_failures(snapshot: Snapshot) -> list[str]:
    return [key for key in snapshot.failures if is_critical_read(key)]


def auxiliary_read_failures(snapshot: Snapshot) -> list[str]:
    return [key for key in snapshot.failures if not is_critical_read(key)]


def unread_auxiliary(before: Snapshot, after: Snapshot) -> set[str]:
    return {key for key in before.reads.keys() | after.reads.keys()
            if not is_critical_read(key) and not (before.known(key) and after.known(key))}


def comparable_read_value(key: str, value, unread: set[str]):
    """Ignore fields derived from an auxiliary probe unavailable on either side."""
    prefix, _, field = key.rpartition(".")
    if field == "network" and prefix + ".neighbors" in unread and isinstance(value, dict) and "pnics" in value:
        return {**value, "pnics": [{k: v for k, v in row.items() if k != "neighbor"} for row in value["pnics"]]}
    if field == "disks" and prefix + ".boot_devices" in unread and isinstance(value, list):
        return [{k: v for k, v in row.items() if k not in ("boot", "boot_evidence", "eligible", "reasons")} for row in value]
    return value


def require_read(snapshot: Snapshot, required=(), *, focused=False, previous=None) -> None:
    """Full reads require critical evidence; focused reads also require freshly read auxiliary evidence."""
    failed = [key for key in snapshot.failures if is_critical_read(key) or focused and (
        previous is None or previous.reads.get(key) != snapshot.reads[key]
    )]
    if failed:
        issues = [read_issue(snapshot, key, snapshot.reads[key].error or snapshot.reads[key].explanation) for key in failed]
    else:
        issues = [read_issue(snapshot, key, "接口未返回本次所需的读回证据。") for key in required if not snapshot.known(key)]
        if "new.connection" in required and snapshot.known("new.connection") and snapshot.get("new.connection").get("connected") is not True:
            issues.append(read_issue(snapshot, "new.connection", "未核实与新主机的连接。"))
    if issues:
        raise ReadFailure(issues)


def note_auxiliary_failures(snapshot: Snapshot, findings: list[Finding]) -> list[Finding]:
    """Expose missing evidence in the table, preserving each rule's grade."""
    failures = {}
    for key in auxiliary_read_failures(snapshot):
        row = snapshot.reads[key]
        failures[key] = read_issue(snapshot, key, row.error or row.explanation)
    if not failures:
        return findings

    def message(keys):
        return "未读到：" + "、".join(
            f"{failures[k]['target']} · {failures[k]['area']}（{k}） · {failures[k]['reason']}" for k in keys
        )

    covered = set()
    result = []
    for finding in findings:
        keys = [key for key in failures if key in finding.evidence]
        if keys:
            covered.update(keys)
            current = message(keys)
            if finding.grade == "block":
                current += "\n" + finding.current
            result.append(replace(finding, current=current, unavailable=True))
        else:
            result.append(finding)
    # Some read-only evidence, such as PBM, has no risk gate of its own.
    # Use an informational unavailable row, with no new approval requirement.
    for key, issue in failures.items():
        if key in covered or key == "cluster.cached_health_raw" and "cluster.health" in covered:
            continue
        prefix = "H" if key.startswith(("host.", "new.")) else "C"
        result.append(Finding(f"{prefix}-read/{key}", issue["area"], "pass", message([key]),
                              "取得辅助读取证据", "此项用于补充核对", "核对连接或权限后可重新读取。",
                              issue["target"], unavailable=True, evidence=snapshot.evidence([key])))
    return result
