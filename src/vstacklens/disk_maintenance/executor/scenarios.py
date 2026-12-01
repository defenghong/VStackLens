"""Constructed OSA rehearsal inputs. All addresses belong to the .invalid domain."""
from __future__ import annotations

from ..model import ACCESS, FULL, Disk, DiskDependency, DiskGroup, Estimate, HealthItem, Host, Partition, Snapshot, Sync, now

ADDRESS = "disk-maintenance.invalid"
INSTANCE = "9a59eed0-9670-4bc4-924b-f1c3b774007c"
CLUSTER = "sim-cluster"
HOST = "sim-esxi-01"
OLD, CACHE, PEER, NEW = ("naa.sim-" + part for part in ("old", "cache", "peer", "new"))
GROUP = "sim-dg-01"
GIB = 1024**3

SCENARIOS = {
    "S-01": "计划内更换 · 四主机全量迁移",
    "S-02": "计划内更换 · 确保可访问",
    "S-03": "三主机 FTT=1 · 不能全量迁移",
    "S-04": "坏盘已消失 · 有其他健康副本",
    "S-05": "坏盘仍被唯一依赖",
    "S-06": "新盘带分区",
    "S-07": "新盘过小且介质不符",
    "S-08": "两块新候选盘",
    "S-08-foreign": "新盘出现在另一主机",
    "S-09": "已有同步进行中",
    "S-10": "缓存盘目标",
    "S-10-last": "最后一块容量盘",
    "S-10-dedup": "原组去重压缩",
    "S-10-esa": "ESA 集群",
    "S-10-stretched": "延伸集群",
    "S-10-two-node": "双节点集群",
    "S-11": "VxRail 只读辅助",
    "S-12": "进入维护期间中断",
    "S-13": "移出旧盘后撤销",
    "S-14": "拔出旧盘后不支持撤销",
    "S-15": "执行中外部退出维护",
    "S-16": "重查时一次读取超时",
    "S-16-twice": "重查时两次读取超时",
    "S-17": "执行中空间不足",
    "S-18": "原已处于维护模式",
    "S-19": "超过对象修复延迟",
    "S-20": "闸门拒绝越界请求",
}


def disk_for(name: str, *, role=None, state="healthy", capacity=800 * GIB, media="ssd") -> Disk:
    return Disk(name=name, device_uuid="scsi-" + name, serial="SN-" + name,
                vsan_uuid="vsan-" + name if role else None, role=role, group_id=GROUP if role else None,
                model="构造 SSD" if media == "ssd" else "构造 HDD", capacity=capacity, media=media,
                present=state != "missing", state=state,
                operational=["ok"] if state == "healthy" else ["lostCommunication"],
                partitions=[], path="/vmfs/devices/disks/" + name, occupied=bool(role),
                usage=["当前 vSAN 磁盘组"] if role else [], eligible=not role,
                qualification="inUse" if role else "eligible", location=["Slot " + name.rsplit("-", 1)[-1]],
                locator_supported=True, locator_on=False, hcl_supported=True)


def preferred_target(scenario: str) -> str:
    return CACHE if scenario == "S-10" else OLD


def fixture(scenario: str) -> Snapshot:
    if scenario not in SCENARIOS:
        raise ValueError("未知离线演练场景")
    timestamp = now()
    hosts = [Host(id=f"sim-esxi-{i:02}", name=f"演练 ESXi {i:02}", uuid=f"sim-hw-{i:02}",
                  vsan_node_uuid=f"sim-vsan-node-{i:02}", version="8.0.3", build="24022510",
                  connected=True, maintenance=False, lockdown="lockdownDisabled", nested=True,
                  running_vms=[], vm_migration_possible=True, disks=[], groups=[], auto_claim=False)
             for i in range(1, (3 if scenario == "S-10-two-node" else 4 if scenario == "S-03" else 5))]
    host = hosts[0]
    old = disk_for(OLD, role="capacity", state="missing" if scenario in {"S-04", "S-05"} else "healthy")
    if old.state == "missing":
        old.locator_supported = False
        old.location = None
    host.disks = [disk_for(CACHE, role="cache", capacity=200 * GIB), old, disk_for(PEER, role="capacity")]
    host.groups = [DiskGroup(id=GROUP, cache=CACHE, members=[OLD, PEER], all_flash=True, mounted=True,
                            efficiency="dedup_compression" if scenario == "S-10-dedup" else "none")]
    if scenario == "S-10-last":
        host.groups[0].members = [OLD]
        host.disks.pop()
    host.estimates = {
        FULL: Estimate(feasible=scenario != "S-03", bytes_to_move=300 * GIB, free_after=1700 * GIB,
                       below_reserve=False, degraded=[], single_copy=[], eta_seconds=1800,
                       reason="三台主机下 FTT=1 缺少全量迁移所需故障域" if scenario == "S-03" else "",
                       source="离线构造的迁移预估", generated_at=timestamp),
        ACCESS: Estimate(feasible=True, bytes_to_move=50 * GIB, free_after=1950 * GIB,
                         below_reserve=False, degraded=["演练对象 A"], single_copy=["演练对象 A"], eta_seconds=420,
                         source="离线构造的迁移预估", generated_at=timestamp),
    }
    if scenario == "S-18":
        host.maintenance = True
        host.maintenance_mode = ACCESS
        host.maintenance_since = timestamp
    return Snapshot(origin="simulation", address=ADDRESS, instance_uuid=INSTANCE, vcenter_version="8.0.3",
                    vcenter_build="24022510", cluster_id=CLUSTER, cluster_name="vSAN 换盘演练",
                    hosts=hosts, vsan_enabled=True, architecture="ESA" if scenario == "S-10-esa" else "OSA",
                    vxrail=scenario == "S-11", stretched=scenario == "S-10-stretched", two_node=scenario == "S-10-two-node",
                    efficiency=host.groups[0].efficiency, repair_delay_minutes=60,
                    health_color="green", health=[HealthItem(name="集群连通性", id="clusterpartition", status="green")],
                    partitioned=False, sync=Sync(objects=2, bytes=62 * GIB) if scenario == "S-09" else Sync(objects=0, bytes=0),
                    inaccessible=0, degraded=1 if old.state == "missing" else 0,
                    degraded_ids=["演练对象 D"] if old.state == "missing" else [],
                    policy_noncompliant=[], policy_scope="构造集群对象", capacity_total=5000 * GIB, capacity_free=2000 * GIB,
                    drs="fullyAutomated", ha_enabled=True, ha_admission=False,
                    dependencies=[DiskDependency(disk_uuid=old.vsan_uuid, complete=True,
                        without_healthy_copy=["演练对象 D"] if scenario == "S-05" else [],
                        degraded_only_by_target=["演练对象 D"], source="构造的完整副本分布")] if old.state == "missing" else [])


def replacement_devices(scenario: str) -> list[Disk]:
    new = disk_for(NEW)
    if scenario == "S-06":
        new.partitions = [Partition(number=1, kind="普通数据分区", start_sector=2048, end_sector=8191)]
        new.eligible = False
        new.qualification = "ineligible_partitions"
    if scenario == "S-07":
        new.capacity = 150 * GIB
        new.media, new.model = "hdd", "构造 HDD"
    return [new, disk_for("naa.sim-extra")] if scenario == "S-08" else [new]
