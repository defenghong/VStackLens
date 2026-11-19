"""Recognize vSAN health test names and grade their native red/yellow states."""
from __future__ import annotations

from vstacklens.collection.maintenance_sdk import field, sequence


# The grades and aliases mirror the read-only deep KB vSAN health policy.
# Packaged standard inspection does not need to load the Deep rulepack.
HEALTH_CHECKS = (
    ("vSAN 对象健康", "P1", "P2", ("vSAN Object Health",)),
    ("vSAN 集群网络分区", "P1", "P2", (
        "vSAN Cluster Partition", "com.vmware.vsan.health.test.clusterpartition",
    )),
    ("vSAN 主机网络连接", "P1", "P2", (
        "Hosts with connectivity issues", "com.vmware.vsan.health.test.hostconnectivity",
    )),
    ("vSAN 小包连通性", "P2", "P3", (
        "Hosts small ping test (connectivity check)", "vSAN: Basic (unicast) connectivity check",
        "com.vmware.vsan.health.test.network.smallping",
    )),
    ("vSAN 大包连通性", "P2", "P3", (
        "Hosts large ping test (MTU check)", "vSAN: MTU check (ping with large packet size)",
        "com.vmware.vsan.health.test.network.largeping",
    )),
    ("vSAN 物理盘运行状态", "P1", "P2", (
        "Operation Health", "com.vmware.vsan.health.test.physdiskoverall",
    )),
    ("vSAN 物理盘拥塞", "P2", "P3", ("Congestion",)),
    ("vSAN 存储控制器认证", "P2", "P3", (
        "SCSI controller is VMware certified", "com.vmware.vsan.health.test.controlleronhcl",
    )),
    ("vSAN 控制器驱动认证", "P2", "P3", (
        "Controller driver is VMware certified", "com.vmware.vsan.health.test.controllerdriver",
    )),
    ("vSAN 控制器固件认证", "P2", "P3", (
        "Controller firmware is VMware certified", "com.vmware.vsan.health.test.controllerfirmware",
    )),
    ("vSAN 主机与 vCenter 时间同步", "P2", "P3", (
        "Time Synchronization Across Hosts and VC", "Time is synchronized across hosts and VC",
    )),
    ("vSAN 后台服务", "P1", "P2", ("vSAN daemon liveness",)),
    ("vSAN 组件元数据", "P1", "P2", (
        "Component Metadata Health", "com.vmware.vsan.health.test.componentmetadata",
    )),
    ("vSAN 主机性能数据上报", "P3", "P3", ("All hosts contributing stats",)),
)

_POLICY = {alias.casefold(): (label, {"red": red, "yellow": yellow})
           for label, red, yellow, aliases in HEALTH_CHECKS for alias in aliases}


def read_checks(summary):
    rows = []
    for group in sequence(field(summary, "groups")) or ():
        for test in sequence(field(group, "groupTests")) or ():
            native_name = str(field(test, "testName") or "").strip()
            identifier = str(field(test, "testId") or "").strip()
            status = str(field(test, "testHealth") or "").strip().casefold()
            if not identifier and not native_name:
                continue
            policy = _POLICY.get(identifier.casefold()) or _POLICY.get(native_name.casefold())
            rows.append({
                "test_id": identifier,
                "test_name": native_name,
                "status": status,
                "label": policy[0] if policy else None,
                "level": policy[1].get(status) if policy else None,
            })
    return rows


def summarize_checks(summaries):
    if not any("standard_health_checks" in summary for summary in summaries):
        return None
    issues = []
    ungraded = 0
    evaluated = 0
    unconfirmed = 0
    for summary in summaries:
        tests = summary.get("standard_health_checks") or ()
        unconfirmed += not tests
        for row in tests:
            if row["label"] and row["status"] in {"green", "red", "yellow"}:
                evaluated += 1
            elif row["label"]:
                unconfirmed += 1
            if row["level"]:
                issues.append(row)
            elif row["status"] in {"red", "yellow"}:
                ungraded += 1
    return {
        "issues": issues,
        "level": min((row["level"] for row in issues), default=None),
        "issue_count": len(issues) if evaluated else None,
        "ungraded_abnormal_count": ungraded,
        "unconfirmed_count": unconfirmed,
    }
