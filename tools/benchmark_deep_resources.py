from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector
from vstacklens.deep.resource_monitor import LocalResourceMonitor
from vstacklens.deep.service import DeepInspectionService
from vstacklens.deep.contracts import DeepDataset, DeepEntity
from vstacklens.deep.logs import MAX_LOG_FILES, MAX_LOG_FILE_BYTES, MAX_LOG_LINE_CHARS, MAX_LOG_LINES, MAX_LOG_TOTAL_BYTES, normalize_powercli_logs


def _run(dataset: Path, root: Path, index: int) -> dict[str, object]:
    report_dir = root / f"run-{index:03d}"
    before = PyVmomiDeepCollector._resource_snapshot()
    monitor = LocalResourceMonitor(lambda: PyVmomiDeepCollector._resource_snapshot(include_network=False), interval_seconds=0.2)
    monitor.start()
    started = time.perf_counter()
    error = None
    try:
        DeepInspectionService().analyze_dataset(dataset, report_dir)
    except Exception as exc:  # noqa: BLE001 - benchmark records one-run failure.
        error = type(exc).__name__
    elapsed = time.perf_counter() - started
    peak = monitor.stop()
    after = PyVmomiDeepCollector._resource_snapshot()
    return {"index": index, "elapsed_sec": round(elapsed, 3), "error": error, "before": before, "after": after, "peak": peak}


def _scaled_dataset(source: Path, object_count: int, destination: Path) -> int:
    dataset = DeepDataset.from_json(source)
    host_count = max(1, round(object_count * 0.05))
    cluster_count = max(1, round(object_count * 0.01))
    datastore_count = max(1, round(object_count * 0.04))
    vm_count = max(0, object_count - host_count - cluster_count - datastore_count)
    templates = {
        "host": next(item for item in dataset.records if item.metadata.get("rule_id") == "SEC-DEEP-003"),
        "vm": next(item for item in dataset.records if item.metadata.get("rule_id") == "VM-DEEP-001"),
        "cluster": next(item for item in dataset.records if item.metadata.get("rule_id") == "CL-DEEP-001"),
        "datastore": next(item for item in dataset.records if item.entity.type == "Datastore"),
    }
    copies = (("host", host_count, "HostSystem"), ("vm", vm_count, "VirtualMachine"), ("cluster", cluster_count, "ClusterComputeResource"), ("datastore", datastore_count, "Datastore"))
    for prefix, count, entity_type in copies:
        template = templates[prefix]
        for index in range(count):
            stable_id = f"bench-{prefix}-{index:06d}"
            clone = template.model_copy(deep=True, update={
                "record_id": f"resource-benchmark-{prefix}-{index:06d}",
                "dataset_id": dataset.dataset_id,
                "entity": DeepEntity(type=entity_type, stable_id=stable_id, display_ref=stable_id),
                "raw_pointer": f"resource-benchmark/{prefix}/{index:06d}",
            })
            dataset.records.append(clone)
    dataset.manifest.scope = {"hosts": host_count, "vms": vm_count, "clusters": cluster_count, "datastores": datastore_count}
    dataset.to_json(destination)
    return host_count + vm_count + cluster_count + datastore_count


def _local_machine_summary() -> dict[str, object]:
    total_memory = None
    try:
        import psutil
        total_memory = int(psutil.virtual_memory().total)
    except Exception:
        if os.name == "nt":
            class _MemoryStatus(ctypes.Structure):
                _fields_ = [("length", ctypes.c_uint32), ("memory_load", ctypes.c_uint32), ("total_phys", ctypes.c_uint64), ("avail_phys", ctypes.c_uint64), ("total_page_file", ctypes.c_uint64), ("avail_page_file", ctypes.c_uint64), ("total_virtual", ctypes.c_uint64), ("avail_virtual", ctypes.c_uint64), ("avail_extended_virtual", ctypes.c_uint64)]

            status = _MemoryStatus()
            status.length = ctypes.sizeof(status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                total_memory = int(status.total_phys)
    return {"platform": platform.platform(), "processor": platform.processor(), "logical_cpu_count": os.cpu_count(), "total_memory_bytes": total_memory}


def _benchmark_log_caps() -> dict[str, object]:
    entity = DeepEntity(type="HostSystem", stable_id="synthetic-log-host", display_ref="synthetic-log-host")
    before = PyVmomiDeepCollector._resource_snapshot(include_network=False)
    monitor = LocalResourceMonitor(lambda: PyVmomiDeepCollector._resource_snapshot(include_network=False), interval_seconds=0.1)
    monitor.start()
    started = time.perf_counter()
    payloads = []
    raw_bytes = 0
    for file_index in range(MAX_LOG_FILES):
        lines = []
        for line_index in range(MAX_LOG_LINES):
            prefix = f"2026-09-24T00:00:00Z ERROR file={file_index:02d} line={line_index:03d} "
            line = prefix + ("x" * max(0, MAX_LOG_LINE_CHARS - len(prefix)))
            lines.append(line)
            raw_bytes += len(line.encode("utf-8"))
        payloads.append({"key": f"synthetic-{file_index:02d}", "status": "ok", "lines": lines, "source": "local.synthetic.log"})
    budget = {"max_bytes": MAX_LOG_TOTAL_BYTES, "used_bytes": 0}
    records = normalize_powercli_logs(
        dataset_id="ds-local-log-cap-benchmark",
        entity=entity,
        collected_at="2026-09-24T00:00:00Z",
        payloads=payloads,
        max_file_bytes=MAX_LOG_FILE_BYTES,
        byte_budget=budget,
    )
    elapsed = time.perf_counter() - started
    peak = monitor.stop()
    after = PyVmomiDeepCollector._resource_snapshot(include_network=False)
    retained_bytes = sum(int(record.metadata.get("retained_bytes") or 0) for record in records)
    maximum_file_bytes = max((int(record.metadata.get("retained_bytes") or 0) for record in records), default=0)
    result = {
        "scope": "local_synthetic_log_normalization_only",
        "input_log_file_count": len(payloads),
        "maximum_log_file_count": MAX_LOG_FILES,
        "input_line_count": len(payloads) * MAX_LOG_LINES,
        "max_lines_per_file": MAX_LOG_LINES,
        "max_characters_per_line": MAX_LOG_LINE_CHARS,
        "raw_input_bytes": raw_bytes,
        "retained_bytes": retained_bytes,
        "max_file_bytes": maximum_file_bytes,
        "policy_max_file_bytes": MAX_LOG_FILE_BYTES,
        "policy_max_total_bytes": MAX_LOG_TOTAL_BYTES,
        "truncated_file_count": sum(1 for record in records if record.metadata.get("truncated")),
        "elapsed_sec": round(elapsed, 3),
        "before": before,
        "after": after,
        "peak": peak,
        "budget_within_limits": len(payloads) <= MAX_LOG_FILES and retained_bytes <= MAX_LOG_TOTAL_BYTES and maximum_file_bytes <= MAX_LOG_FILE_BYTES,
    }
    if not result["budget_within_limits"]:
        raise RuntimeError("local synthetic log normalization exceeded its configured limits")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="本地 Deep Dataset Replay 资源基准；不会连接 VMware。")
    parser.add_argument("--dataset", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--runs", type=int, default=2)
    parser.add_argument("--parallelism", type=int, default=2)
    parser.add_argument("--object-counts", default="small=100,medium=500,large=1500", help="本机合成环境规模，例如 small=100,medium=500,large=1500")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    scales = []
    for item in args.object_counts.split(","):
        name, count = item.split("=", 1)
        scales.append((name.strip(), int(count)))
    results = []
    for name, requested_objects in scales:
        scale_root = args.out / name
        scale_root.mkdir(parents=True, exist_ok=True)
        scaled_path = scale_root / "scaled-dataset.json"
        actual_objects = _scaled_dataset(args.dataset, requested_objects, scaled_path)
        serial_root = scale_root / "serial"
        parallel_root = scale_root / "parallel"
        serial_started = time.perf_counter()
        serial = [_run(scaled_path, serial_root / f"run-{index:03d}", index) for index in range(args.runs)]
        serial_harness_elapsed = time.perf_counter() - serial_started
        parallel_started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=max(1, args.parallelism)) as executor:
            parallel = list(executor.map(lambda index: _run(scaled_path, parallel_root / f"run-{index:03d}", index), range(args.runs)))
        parallel_harness_elapsed = time.perf_counter() - parallel_started
        results.append({"size": name, "requested_object_count": requested_objects, "actual_object_count": actual_objects, "dataset_record_count": len(DeepDataset.from_json(scaled_path).records), "serial": {"run_elapsed_sec": round(sum(float(item["elapsed_sec"]) for item in serial), 3), "harness_elapsed_sec": round(serial_harness_elapsed, 3), "runs": serial}, "parallel": {"run_elapsed_sec": round(sum(float(item["elapsed_sec"]) for item in parallel), 3), "harness_elapsed_sec": round(parallel_harness_elapsed, 3), "runs": parallel}})
    result = {"dataset": str(args.dataset), "local_machine": _local_machine_summary(), "runs_per_size": args.runs, "parallelism": args.parallelism, "sizes": results, "scope": "local_synthetic_deep_dataset_replay_only", "log_cap_test": _benchmark_log_caps()}
    (args.out / "resource_benchmark.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
