"""Inspection-time presence decisions shared by historical analyses."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta


STATE_CHECKS = {
    "device_paths_dead", "device_paths_all_down", "device_present", "datastore_inaccessible", "vmnic_down",
    "host_not_connected", "vsan_vmk_missing", "vcls_not_healthy",
}
RECENT_INTERVAL = timedelta(days=7)


@dataclass(frozen=True, slots=True)
class Presence:
    present: bool | None
    method: str
    first: datetime | None
    last: datetime | None
    observed: object = None
    fallback_from: str | None = None

    def diagnostic(self) -> dict:
        return {
            "method": self.method, "still_present": self.present,
            "first_occurred_utc": self.first.astimezone(UTC).isoformat() if self.first else None,
            "last_occurred_utc": self.last.astimezone(UTC).isoformat() if self.last else None,
            "observed_state": self.observed, "fallback_from": self.fallback_from,
        }


def assess_presence(mode, timestamps, inspection_end, *, state=(None, None)) -> Presence:
    times = [stamp for stamp in timestamps if stamp is not None and stamp.tzinfo is not None]
    first, last = (min(times), max(times)) if times else (None, None)
    fallback = None
    if mode == "persistent":
        return Presence(True, mode, first, last)
    if mode == "ended":
        return Presence(False if last else None, mode, first, last)
    if mode.startswith("state:"):
        current, observed = state
        if current is not None:
            return Presence(current, mode, first, last, observed)
        fallback = mode
    if last is None or inspection_end is None or last > inspection_end:
        present = None
    else:
        present = inspection_end - last <= RECENT_INTERVAL
    return Presence(present, "recent", first, last, fallback_from=fallback)


def recovery_note(presence: Presence | None) -> str:
    if presence is None or presence.present is not False:
        return ""
    if presence.method == "state:host_ha":
        return "采集时主机 HA 状态正常" if presence.observed.get("das_host_state") else "采集时无对应的 HA 配置异常"
    return {
        "recent": "最近 7 天的已采记录中无再次命中",
        "ended": "这次操作或事件已结束",
        "state:host_not_connected": "采集时主机已连接",
        "state:datastore_inaccessible": "采集时该数据存储已挂载且可访问",
        "state:alarm_triggered": "采集时同一对象的告警已停止触发",
        "state:vmnic_down": "采集时网卡链路已连通",
        "state:vcls_not_healthy": "采集时 vSphere 集群服务状态正常",
        "state:vsan_vmk_missing": "采集时已配置 vSAN 网络接口",
        "state:device_paths_dead": "采集时设备路径状态已恢复",
        "state:device_paths_all_down": "采集时设备仍有可用路径",
        "state:device_present": "采集时设备已从主机清单移除",
    }.get(presence.method, "")
