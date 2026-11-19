from __future__ import annotations

from typing import Any
from datetime import datetime
from math import isfinite

from vstacklens.deep.contracts import DatasetRecord, DeepDataset, DeepSource


def vm_vcpu_count(vm: Any) -> int | None:
    try:
        value = int(getattr(getattr(getattr(vm, "config", None), "hardware", None), "numCPU", 0))
        return value if value > 0 else None
    except Exception:
        return None


def is_running(vm: Any) -> bool:
    try:
        return str(getattr(getattr(vm, "runtime", None), "powerState", "")) == "poweredOn"
    except Exception:
        return False


def scheduling_basis(entity: Any, *, virtual_machine: bool, limit: int = 2500) -> dict[str, Any]:
    if virtual_machine:
        count = vm_vcpu_count(entity)
        return {
            "vcpu_count": count,
            "ready_basis": "virtual_machine_per_vcpu" if count else "missing_vcpu_count",
            "estimated": False,
        }
    try:
        vms = list(getattr(entity, "vm", []) or [])
        if not vms or len(vms) > limit:
            raise ValueError("running VM inventory unavailable")
        total = 0
        for vm in vms:
            state = str(getattr(getattr(vm, "runtime", None), "powerState", "") or "")
            if state not in {"poweredOn", "poweredOff", "suspended"}:
                raise ValueError("VM runtime state unavailable")
            if state != "poweredOn":
                continue
            count = vm_vcpu_count(vm)
            if count is None:
                raise ValueError("running VM vCPU count unavailable")
            total += count
        if total <= 0:
            raise ValueError("no running vCPU denominator")
        return {"vcpu_count": total, "ready_basis": "host_running_vcpu_estimate", "estimated": True}
    except Exception:
        return {"vcpu_count": None, "ready_basis": "missing_running_vcpu_count", "estimated": True}


def ready_percent(milliseconds: float, interval_seconds: int, vcpu_count: int) -> float:
    if interval_seconds <= 0 or vcpu_count <= 0:
        raise ValueError("CPU scheduling normalization requires a positive interval and vCPU count")
    return milliseconds / (interval_seconds * 10 * vcpu_count)


def longest_breach(values: list[float], threshold: float) -> int:
    best = current = 0
    for value in values:
        current = current + 1 if value >= threshold else 0
        best = max(best, current)
    return best


def sustained_breach(record: DatasetRecord, values: list[float], threshold: float) -> int:
    stamps = record.metadata.get("sample_timestamps", [])
    if len(stamps) != len(values):
        return longest_breach(values, threshold)
    best = current = 0
    previous = None
    for stamp, value in zip(stamps, values):
        try:
            instant = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
            gap = (instant - previous).total_seconds() if previous else None
            if gap is not None and not 0 < gap <= (record.interval_sec or 300) * 1.5:
                current = 0
            current = current + 1 if value >= threshold else 0
            best = max(best, current)
            previous = instant
        except (ValueError, TypeError):
            current, previous = 0, None
    return best


def normalize_scheduling_inputs(dataset: DeepDataset) -> tuple[DeepDataset, list[DatasetRecord]]:
    copy = dataset.model_copy(deep=True)
    supplemental = []
    for index, record in enumerate(copy.records):
        if record.kind != "perf" or record.selector.get("counter") not in {"cpu.ready", "cpu.costop"}:
            continue
        if record.metadata.get("per_vcpu_normalized") is True:
            continue
        count = record.metadata.get("vcpu_count") or record.metadata.get("running_vcpu_count")
        try:
            count = int(count)
        except (TypeError, ValueError):
            count = 0
        basis = str(record.metadata.get("ready_basis") or "")
        values = record.metadata.get("sample_values")
        normalized = record.model_copy(deep=True)
        normalized.record_id += "-per-vcpu"
        normalized.raw_pointer = f"derived/perf.ndjson#{normalized.record_id}"
        normalized.source = DeepSource(api="CPU scheduling normalization", collector="vstacklens.deep.performance")
        normalized.metadata.update(
            analysis_normalized=True, input_pointers=[record.raw_pointer], vcpu_count=count or None,
        )
        if count <= 0:
            normalized.window.completeness = 0
            normalized.metadata.update(
                metric_usable=False, normalization_reason="missing_vcpu_denominator",
                sample_values=[], per_vcpu_normalized=False,
            )
            normalized.summary = "调度等待样本缺少虚拟 CPU 分母，资料不足，不能由主机累计值判断虚拟机异常。"
        else:
            divisor = count
            if record.unit in {"millisecond", "ms"}:
                divisor *= int(record.interval_sec or 0) * 10
            if divisor <= 0:
                normalized.window.completeness = 0
                normalized.metadata["metric_usable"] = False
            else:
                if isinstance(values, list):
                    output = [float(item) / divisor for item in values]
                    if not all(isfinite(item) and item >= 0 for item in output):
                        normalized.window.completeness = 0
                        normalized.metadata["metric_usable"] = False
                        copy.records[index] = normalized
                        supplemental.append(normalized)
                        continue
                    normalized.metadata["sample_values"] = output
                    normalized.value = {
                        "first": output[0], "last": output[-1], "max": max(output),
                        "min": min(output), "average": sum(output) / len(output),
                    } if output else None
                elif isinstance(record.value, dict):
                    normalized.value = {
                        key: float(value) / divisor for key, value in record.value.items()
                        if isinstance(value, (int, float))
                    }
                else:
                    normalized.value = float(record.value) / divisor
                normalized.unit = "percent"
                normalized.metadata.update(
                    metric_usable=True, per_vcpu_normalized=True,
                    ready_basis=basis or (
                        "virtual_machine_per_vcpu" if "VirtualMachine" in record.entity.type
                        else "host_running_vcpu_estimate"
                    ),
                    estimated="VirtualMachine" not in record.entity.type,
                )
        copy.records[index] = normalized
        supplemental.append(normalized)
    vm_ready_hosts = {
        record.metadata.get("host_id") for record in copy.records
        if record.kind == "perf" and record.selector.get("counter") == "cpu.ready"
        and "VirtualMachine" in record.entity.type
        and record.metadata.get("per_vcpu_normalized") and record.window.completeness > 0
        and record.metadata.get("host_id")
    }
    if vm_ready_hosts:
        for record in copy.records:
            if record.selector.get("counter") == "cpu.ready" and record.entity.stable_id in vm_ready_hosts:
                record.metadata["analysis_eligible"] = False
    return copy, supplemental
