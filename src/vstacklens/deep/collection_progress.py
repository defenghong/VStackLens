from __future__ import annotations

import math
import threading
import time
from contextlib import contextmanager


PHASE_LABELS = {
    "connection": "连接 vCenter", "session.content": "读取 vCenter 会话信息", "connection.disconnect": "关闭 vCenter 会话",
    "inventory.hosts": "读取主机清单", "inventory.vms": "读取虚拟机清单", "inventory.clusters": "读取集群清单",
    "inventory.datastores": "读取数据存储清单", "lifecycle.certificate": "读取证书", "lifecycle.inventory": "读取版本与许可",
    "vm.snapshot": "读取虚拟机快照", "vm.hidden_risk": "读取虚拟机配置", "vm.guest_os_support": "核对来宾系统支持",
    "vm.guest_os_support.summary": "汇总来宾系统支持", "vm.guest_os_support.capability": "汇总来宾系统资料",
    "cluster.drift": "读取集群配置差异", "cluster.hidden_risk": "读取集群与高可用配置",
    "storage.hidden_risk": "读取存储与链路配置", "storage.datastore_access": "读取数据存储挂载",
    "storage.policy.compliance": "读取存储策略合规状态", "storage.policy.capability": "汇总存储策略资料",
    "storage.thin_provision": "读取精简置备", "capacity.trend": "整理容量数据", "network.hidden_risk": "读取网络与网卡配置",
    "hardware.sensors": "读取硬件传感器", "hardware.components": "读取硬件部件", "hardware.compatibility": "核对硬件兼容性",
    "hardware.compatibility.summary": "汇总硬件兼容性", "hardware.compatibility.capability": "汇总硬件兼容资料",
    "vsan.management": "读取 vSAN 管理数据", "vsan.records": "整理 vSAN 配置", "vsan.performance": "读取 vSAN 性能",
    "vsan.health.checks": "整理 vSAN 分项健康检查",
    "vsan.performance.records": "整理 vSAN 性能", "event.history": "读取事件历史", "event.normalize": "整理事件历史",
    "event.raw_export": "保存事件证据", "task.history": "读取任务历史", "preflight": "预检 ESXi 连接",
    "knowledge.inventory": "读取知识规则所需硬件资料",
    "alarm.current": "读取当前触发的告警",
    "logs.history": "读取环境日志", "logs.vcenter": "读取 vCenter 日志", "logs.host": "读取 ESXi 主机日志",
    "capability.probe": "探测可采集资料", "performance.daily": "读取每日性能历史", "performance.enhanced": "读取增强性能",
    "event.references": "整理事件证据引用", "evidence.correlation": "核对日志与事件关联", "analysis": "分析与生成报告",
}


class ProgressSteps:
    """One heartbeat per active step, including while its read is blocked."""

    def __init__(self, callback=None, *, clock=time.monotonic, heartbeat_seconds=24):
        self.callback = callback
        self.clock = clock
        self.heartbeat_seconds = heartbeat_seconds
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread = None
        self._active = {}

    def __enter__(self):
        if self.callback:
            self._thread = threading.Thread(target=self._run, name="deep-progress", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, *_):
        if self._thread:
            self._stop.set()
            self._thread.join(timeout=1)

    def _run(self):
        while not self._stop.wait(min(4, self.heartbeat_seconds)):
            self.heartbeat()

    def _send(self, entry, state):
        event = dict(entry["event"], state=state, elapsed_seconds=round(self.clock() - entry["start"], 1))
        entry["last"] = self.clock()
        try:
            self.callback(event)
        except Exception:
            pass

    def heartbeat(self):
        with self._lock:
            now = self.clock()
            for entry in list(self._active.values()):
                if now - entry["last"] >= self.heartbeat_seconds:
                    self._send(entry, "heartbeat")

    @contextmanager
    def stage(self, phase, *, key=None, total=None, detail="", **fields):
        marker = (phase, key)
        entry = {"event": {
            "phase": phase, "label": PHASE_LABELS.get(phase, "采集资料"),
            "completed": 0, "total": total, "detail": detail, **fields,
        }, "start": self.clock(), "end": "finished"}
        if self.callback:
            with self._lock:
                self._active[marker] = entry
                self._send(entry, "started")
        try:
            yield
        except BaseException:
            self.update(phase, key=key, outcome="failed", detail="处理未完成", emit=False)
            raise
        finally:
            if self.callback:
                with self._lock:
                    if self._active.get(marker) is entry:
                        del self._active[marker]
                    self._send(entry, entry["end"])

    def update(self, phase, *, key=None, outcome=None, emit=True, force=False, **fields):
        if self.callback:
            with self._lock:
                entry = self._active.get((phase, key))
                if entry is None:
                    return
                entry["event"].update(fields)
                if outcome:
                    entry["end"] = outcome
                if emit and (force or self.clock() - entry["last"] >= 0.5):
                    self._send(entry, "progress")

    def skipped(self, phase, **fields):
        with self.stage(phase, **fields):
            self.update(phase, key=fields.get("key"), outcome="skipped", detail="本次未读取", emit=False)


def estimate_collection(hosts: list[dict], *, vm_count=0, direct_limit=8, vcenter_limit=4,
                        direct_rows_per_second=12000, vcenter_rows_per_second=2500):
    durations = {True: [], False: []}
    measured_rows, assumed_rows = 0, 0
    for host in hosts:
        counts = host.get("line_counts") or {}
        rotation = host.get("logger_rotation") or {}
        lines = 0
        for category in ("vmkernel", "fdm", "hostd", "vpxa"):
            known = counts.get(category, counts.get("ha") if category == "fdm" else None)
            if isinstance(known, int) and known >= 0:
                lines += known
                measured_rows += known
            else:
                size = (rotation.get(category) or {}).get("size_kib") or 1024
                guess = math.ceil(size * 1024 / 256)
                lines += guess
                assumed_rows += guess
        direct = bool(host.get("success"))
        seconds = lines / (direct_rows_per_second if direct else vcenter_rows_per_second)
        if direct:
            seconds += sum(((rotation.get(category) or {}).get("size_kib") or 1024) * 1024 / 180000
                           for category in ("vobd", "syslog", "vmkwarning"))
        durations[direct].append(seconds)
    seconds = 0
    for direct, values in durations.items():
        limit = direct_limit if direct else vcenter_limit
        if values:
            seconds = max(seconds, max(values), sum(values) / max(1, min(limit, len(values))))
    seconds += len(hosts) * 0.4 + math.ceil((vm_count + len(hosts) * 8) / 75) + 10
    return {"estimated_seconds": round(seconds, 1), "measured_line_count": measured_rows,
            "assumed_line_count": assumed_rows, "vm_count": vm_count, "host_count": len(hosts),
            "direct_rows_per_second": direct_rows_per_second, "vcenter_rows_per_second": vcenter_rows_per_second,
            "basis": "可定位的行数优先；缺失时以轮转大小及平均每行256字节估算，含并发、性能批次及报告开销。"}


def probe_line_counts(manager, *, host=None, cancelled=lambda: False):
    from vstacklens.deep.logs import log_category_for_descriptor
    counts = {}
    if manager is None or cancelled():
        return counts
    try:
        descriptors = manager.QueryDescriptions(host=host) if host is not None else manager.QueryDescriptions()
        for descriptor in descriptors or []:
            category = log_category_for_descriptor(descriptor, scope="host")
            if category not in {"vmkernel", "ha", "hostd", "vpxa"} or cancelled():
                continue
            arguments = {"key": descriptor.key, "lines": 1}
            if host is not None:
                arguments["host"] = host
            head = manager.BrowseDiagnosticLog(**arguments, start=0)
            if not getattr(head, "lineText", None):
                counts[category] = 0
                continue
            page = manager.BrowseDiagnosticLog(**arguments, start=2147483647)
            end = getattr(page, "lineEnd", None)
            if getattr(page, "lineText", None) and isinstance(end, int) and 0 <= end < 2147483646:
                counts[category] = max(0, end - int(getattr(head, "lineStart", 0)) + 1)
    except Exception:
        pass
    return counts


class CollectionProgress:
    def __init__(self, total_hosts, estimate, callback=None, *, clock=time.monotonic):
        self.total = total_hosts
        self.estimate = dict(estimate)
        self.callback = callback
        self.clock, self.started = clock, clock()
        self.lock = threading.Lock()
        self.hosts = {}
        self.file_bytes = {}
        self.host_bytes = {}
        self.corrected = False

    def update(self, event):
        with self.lock:
            key = event.get("host_id")
            if key and event.get("category") and "read_bytes" in event:
                file_key = (key, event.get("source_route"), event["category"])
                previous = self.file_bytes.get(file_key, 0)
                current = max(previous, event["read_bytes"] or 0)
                self.file_bytes[file_key] = current
                self.host_bytes[key] = self.host_bytes.get(key, 0) + current - previous
            if key and event.get("entity_type") != "vCenter":
                self.hosts[key] = {**self.hosts.get(key, {}), **event}
            elapsed = self.clock() - self.started
            if event.get("kind") == "file_finished" and not self.corrected:
                seconds, lines = event.get("read_seconds", 0), event.get("read_lines", 0)
                if seconds > 0 and lines:
                    rate = lines / seconds
                    prior = self.estimate["direct_rows_per_second"] if event.get("source_route") == "direct" else self.estimate["vcenter_rows_per_second"]
                    factor = max(0.25, min(4, prior / rate))
                    self.estimate["estimated_seconds"] *= factor
                    self.estimate.update(first_file_rows_per_second=round(rate, 1), corrected_after_first_file=True)
                    self.corrected = True
            completed = sum(bool(item.get("host_complete")) for item in self.hosts.values())
            remaining = max(1 if completed < self.total else 0, self.estimate["estimated_seconds"] - elapsed)
            output = {**event, "completed_hosts": completed, "total_hosts": self.total,
                      "host_read_bytes": self.host_bytes.get(key, 0),
                      "expected_remaining_seconds": round(remaining, 1), "estimate": dict(self.estimate)}
        if self.callback:
            try:
                self.callback(output)
            except Exception:
                pass
        return output
