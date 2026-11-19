from __future__ import annotations

import re
from datetime import datetime
from math import isfinite
from zoneinfo import ZoneInfo

from vstacklens.deep.collection_window import instant
from vstacklens.deep.contracts import DeepCategory, DeepFinding, DeepReport
from vstacklens.deep.customer_meanings import MEANINGS
from vstacklens.deep.occurrence_counts import merge_window_counts


PHRASES = {
    "Host Hardware Status": "主机硬件状态", "vSAN Performance Service": "vSAN 性能服务",
    "Broadcom Compatibility Guide": "Broadcom 兼容性指南",
    "VM Storage Policies Compliance": "虚拟机存储策略合规", "Storage Policy": "存储策略",
    "Host CPU Usage": "主机 CPU 使用率", "CPU Usage": "CPU 使用率",
    "Storage Latency": "存储延迟", "Memory Balloon": "内存气球回收",
    "Active Memory": "活动内存", "Thin Provision": "精简置备", "Guest OS": "客户机操作系统",
    "VM Reservation Limit 或 Shares": "虚拟机资源预留、限制或份额",
    "Admission Control": "准入控制", "Disk Group": "磁盘组", "Port Group": "端口组",
    "Storage Path": "存储路径", "SAN Fabric": "SAN 交换网络", "vDS proxy": "分布式交换机代理",
    "vSAN Object Health": "vSAN 对象健康", "Object Health": "对象健康",
    "VMware PerformanceManager": "VMware 性能接口", "link-state": "链路状态",
    "up/down": "连通与断开", " down/up": "断开与连通", "Build": "构建号",
    "VDS proxy": "分布式交换机代理", "本 Finding": "本项发现", "used 高于 total": "已用量高于总容量",
    "网络 MTU VLAN 或 Teaming 配置漂移": "网络 MTU、VLAN 或网卡绑定配置不一致",
    "VMware Tools 上报状态": "客户机工具的状态上报情况",
    "Alarm 状态变化历史": "告警触发记录", "告警状态变化历史": "告警触发记录",
    "告警状态反复变化": "告警反复触发", "DRS 异常历史": "DRS 调度异常",
    "vMotion 失败模式": "虚拟机迁移失败", "重复失败任务模式": "任务反复失败",
    "HA 隔离或重启历史": "HA 可用性异常",
    "vCenter Alarm 事件": "vCenter 告警事件", "Teaming/LACP": "网卡绑定与链路聚合",
}
ENUMS = {
    "guesttoolsnotrunning": "客户机工具未运行", "guesttoolsnotinstalled": "客户机工具未安装",
    "guestToolsNotRunning": "客户机工具未运行", "guestToolsNotInstalled": "客户机工具未安装",
    "guestToolsRunning": "客户机工具正在运行", "poweredOff": "已关机", "poweredOn": "已开机",
    "notRunning": "未运行", "notSupported": "不受支持", "unsupported": "不受支持",
    "legacy": "旧版支持级别", "deprecated": "已弃用", "supported": "受支持",
    "inaccessible": "不可访问", "orphaned": "孤立", "connected": "已连接",
    "disconnected": "已断开", "partiallyAutomated": "部分自动化", "fullyAutomated": "完全自动化",
    "manual": "手动", "nonCompliant": "不合规", "outOfDate": "状态过期",
    "unknown": "未知", "INSUFFICIENT_DATA": "资料不足", "NOT_EVALUATED": "未评估",
    "UNAVAILABLE": "接口不可用", "PASS": "通过", "FINDING": "发现异常",
}
ISO_TIME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})")
RULE_ID = re.compile(r"\b(?:VSL-)?[A-Z]+-(?:DEEP-|LOG-)?\d{3}\b")
ENGLISH_SENTENCE = re.compile(r"\b[A-Za-z]+(?:[ \t]+[A-Za-z]+){2,}\b")
INTERNAL_SERVICE_ACCOUNT = re.compile(
    r"(?i)(?:[a-z0-9_.-]+\\)?(?:vpxd-extension-|vsphere-webclient-|com\.vmware\.)[a-z0-9_.-]+(?:@[a-z0-9_.-]+)?"
)
CHINESE = r"\u3400-\u9fff，。！？；：、（）【】《》“”‘’…—"
CHINESE_SPACE = re.compile(r"(?<=[" + CHINESE + r"])\s+(?=[" + CHINESE + r"])")
_PUNCTUATION_SPACE = re.compile(r"[ \t]*([，。！？；：、（）「」《》【】])[ \t]*")
_MEASUREMENT = re.compile(r"(?<![\d.])(-?[0-9][0-9,]*(?:\.[0-9]+)?)[ \t]*(毫秒|%)")


def display_time(value: str | None) -> str:
    if not value:
        return "时间无法判定"
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return "时间无法判定"
        return stamp.astimezone(ZoneInfo("Asia/Shanghai")).strftime("%Y年%m月%d日 %H:%M:%S（北京时间）")
    except (ValueError, TypeError):
        return "时间无法判定"


def chinese_text(text: str) -> str:
    for source, target in PHRASES.items():
        text = text.replace(source, target)
    for source, target in ENUMS.items():
        text = re.sub(r"(?<![A-Za-z])" + re.escape(source) + r"(?![A-Za-z])", target, text)
    text = ISO_TIME.sub(lambda match: display_time(match.group()), text)
    return CHINESE_SPACE.sub("", RULE_ID.sub("对应检查", text))


def localize_rule(rule):
    return rule.model_copy(update={
        **{field: chinese_text(getattr(rule, field)) for field in (
            "title", "verification_guidance", "diagnosis_boundary",
        )},
        "disconfirming_conditions": [chinese_text(item) for item in rule.disconfirming_conditions],
    })


def _values(finding: DeepFinding) -> list:
    return [item.value_summary.get("value") for item in finding.evidence]


def _specific_fact(finding: DeepFinding) -> str:
    values = _values(finding)
    numbers = [float(value) for value in values if isinstance(value, (int, float))]
    dictionaries = [value for value in values if isinstance(value, dict)]
    count = len({item.stable_id for item in finding.entities})
    rule = finding.rule_id
    if rule == "VM-DEEP-001" and numbers:
        return f"{count} 台虚拟机存在超出快照年龄阈值的快照，最久已存在 {max(numbers):g} 天。"
    if rule == "VM-DEEP-006" and numbers:
        return f"{count} 台虚拟机的快照链达到检查阈值，最深为 {max(numbers):g} 层。"
    if rule == "LIFE-DEEP-002":
        versions = max((len(value) for value in values if isinstance(value, list)), default=0)
        return f"采集时集群存在 {versions} 种 ESXi 版本或构建号组合，需要核对升级安排。"
    if rule == "VM-DEEP-002":
        return f"采集时 {count} 台虚拟机处于孤立或不可访问状态，尚需核查业务影响。"
    if rule == "VM-DEEP-004":
        return f"采集时 {count} 台虚拟机的虚拟硬件版本低于已取得的适用最低基线；不依据版本数量判断。"
    if rule == "VM-DEEP-005" and dictionaries:
        cpu = max((value["cpu_limit_mhz"] for value in dictionaries
                   if isinstance(value.get("cpu_limit_mhz"), (int, float))), default=-1)
        memory = max((value["memory_limit_mb"] for value in dictionaries
                      if isinstance(value.get("memory_limit_mb"), (int, float))), default=-1)
        details = []
        if isinstance(cpu, (int, float)) and cpu >= 0:
            details.append(f"已设 CPU 上限的最大值为 {cpu:g} MHz")
        if isinstance(memory, (int, float)) and memory >= 0:
            details.append(f"已设内存上限的最大值为 {memory:g} MB")
        reserved = sum(
            state.get("cpu_reservation_high") is True or state.get("memory_reservation_high") is True
            for value in dictionaries if (state := value.get("resource_state"))
        )
        if reserved:
            details.append(f"其中 {reserved} 台达到预留复核阈值")
        return f"{count} 台虚拟机的资源限制、预留或份额设置需复核。" + "。".join(details)
    if rule == "VM-DEEP-007":
        return f"采集时 {count} 台虚拟机配置的操作系统类型与客户机报告不一致；尚未进入客户机核实。"
    if rule == "CL-DEEP-004" and dictionaries:
        return "".join(dict.fromkeys(str(item.value_summary.get("summary") or "") for item in finding.evidence)) or finding.fact
    if rule == "CL-DEEP-005" and dictionaries:
        return "".join(dict.fromkeys(str(item.value_summary.get("summary") or "") for item in finding.evidence)) or finding.fact
    if rule == "VSAN-DEEP-001" and numbers:
        return f"采集时 vSAN 数据存储最高使用率为 {max(numbers):.2f}%。"
    if rule == "VSAN-DEEP-002" and dictionaries:
        return f"采集时 vSAN 对象健康接口报告 {sum(int(value.get('issue_count') or 0) for value in dictionaries)} 项异常。"
    if rule == "VSAN-DEEP-003" and dictionaries:
        return f"采集时 vSAN 有 {sum(int(value.get('suspended_object_count') or 0) for value in dictionaries)} 个对象的重新同步暂停。"
    if finding.category == DeepCategory.HISTORICAL_HEALTH and numbers and rule != "NET-DEEP-001":
        return f"已取得的历史材料中，{count} 个对象可核实 {sum(numbers):g} 条相关异常记录；不能由历史记录确认当前仍存在。"
    return finding.fact


def _priority(finding: DeepFinding) -> None:
    if finding.display_priority is None:
        finding.impact_text = ""
        finding.urgency_text = ""
        return
    rule = finding.rule_id
    if rule in {"CL-DEEP-001", "LIFE-DEEP-002", "VM-DEEP-007"}:
        finding.display_priority = "P3"
    if rule == "NET-DEEP-004" and not any(
        isinstance(value, dict) and (value.get("drift_kind") == "vsan" or value.get("carries_vsan")) for value in _values(finding)
    ):
        finding.display_priority = "P3"
    if rule == "STO-DEEP-001":
        finding.display_priority = "P1"
    if finding.display_priority == "P4":
        finding.report_visible = False
        finding.impact_text = ""
        finding.urgency_text = ""
        return
    priority = finding.display_priority
    finding.impact = "high" if priority == "P1" else "medium" if priority == "P2" else "low"
    finding.urgency = "prompt" if priority == "P1" else "soon" if priority == "P2" else "planned"
    finding.impact_text = {"high": "潜在高影响，需核查受影响业务与范围。",
                           "medium": "可能影响性能或可用性，需要针对性复核。",
                           "low": "配置、兼容性或早期异常线索，尚未确认业务影响。"}[finding.impact]
    finding.urgency_text = {"prompt": "尽快核查", "soon": "近期安排核查", "planned": "计划内复核"}[finding.urgency]


def localize_findings(findings: list[DeepFinding]) -> None:
    for finding in findings:
        finding.fact = _specific_fact(finding)
        original_summary = finding.evidence[0].value_summary.get("summary") if finding.evidence else None
        if original_summary is not None and finding.finding == original_summary:
            finding.finding = finding.fact
        for field in ("title", "fact", "finding", "verification_guidance", "diagnosis_boundary"):
            text = chinese_text(getattr(finding, field))
            if ENGLISH_SENTENCE.search(text):
                # Unknown vendor prose is still available verbatim in Dataset, never asserted as a translated fact.
                text = (f"该检查在 {len(finding.entities)} 个对象中取得异常证据，具体数值、对象和原文见证据记录。"
                        if field in {"fact", "finding"} else "请结合对应设备、原始证据和采集时间只读复核。")
            setattr(finding, field, text)
        finding.disconfirming_conditions = [chinese_text(item) for item in finding.disconfirming_conditions]
        for evidence in finding.evidence:
            evidence.value_summary["summary"] = chinese_text(str(evidence.value_summary.get("summary") or ""))
        _priority(finding)
        finding.impact_text = chinese_text(finding.impact_text)
        finding.urgency_text = chinese_text(finding.urgency_text)


_GENERAL_IMPACT = {
    "潜在高影响，需核查受影响业务与范围。",
    "可能影响性能或可用性，需要针对性复核。",
    "配置、兼容性或早期异常线索，尚未确认业务影响。",
}
_GENERIC_EVIDENCE = (
    "已保存事件中可核实该对象存在",
    "同一对象的一项告警在已保存事件中",
)
_ENGINEERING_CLAUSES = (
    "不能由历史记录确认当前仍存在", "不推断未采范围", "尚未进入客户机核实",
    "不据此", "只读核对不影响业务", "不依据版本数量判断",
)


def customer_prose(value: str) -> str:
    parts = re.split(r"([。！？；;])", chinese_text(INTERNAL_SERVICE_ACCOUNT.sub("vCenter 内部服务", value)))
    clauses = []
    for index in range(0, len(parts), 2):
        clause = parts[index].strip()
        if not clause or any(fragment in clause for fragment in _ENGINEERING_CLAUSES):
            continue
        end = parts[index + 1] if index + 1 < len(parts) else ""
        clauses.append(clause + ("。" if end in {"；", ";"} else end))
    joined = "".join(clauses).replace("只读核对", "核对").replace("只读复核", "复核")
    joined = _PUNCTUATION_SPACE.sub(r"\1", joined)
    return _MEASUREMENT.sub(lambda match: _formatted_measurement(float(match[1].replace(",", "")), match[2]), joined)


def occurrence_period(first, last) -> str:
    begin, end = instant(first), instant(last)
    if begin is None or end is None:
        return ""
    zone = ZoneInfo("Asia/Shanghai")
    start_text, end_text = (stamp.astimezone(zone).strftime("%Y-%m-%d %H:%M:%S") for stamp in (begin, end))
    if begin == end:
        return f"发生于 {start_text}（北京时间）"
    return f"首次 {start_text}，最近一次 {end_text}（北京时间）"


def occurrence_peak(rows) -> str:
    units = {"ms": ("毫秒", 1), "us": ("毫秒", 1000), "pct": ("%", 1), "count": ("次", 1)}
    peaks = [(row.peak / units[row.unit][1], units[row.unit][0]) for row in rows
             if row.unit in units and row.peak is not None and isfinite(row.peak)]
    if not peaks or len({unit for _, unit in peaks}) != 1:
        return ""
    value, label = max(peaks)
    return f"最高 {_formatted_measurement(value, label)}"


def count_window_text(window):
    if not window:
        return ""
    def dates(first, last, *, count=None):
        start, end = instant(first), instant(last)
        if not start or not end:
            return ""
        zone = ZoneInfo("Asia/Shanghai")
        left, right = start.astimezone(zone).strftime("%Y-%m-%d"), end.astimezone(zone).strftime("%Y-%m-%d")
        return left if left == right else f"{left}{'、' if count == 2 else ' 至 '}{right}"

    recent = dates(window.get("first"), window.get("last"))
    older = dates(window.get("older_first"), window.get("older_last"), count=window["older_count"])
    if window["count"] == 0 and window["older_count"]:
        return f"均在最近 {window['days']} 天之前" + (f"（{older}）" if older else "")
    text = f"最近 {window['days']} 天内 {window['count']:,} 次" + (f"（{recent}）" if recent else "")
    if window["older_count"]:
        text = "其中" + text + f"，另 {window['older_count']:,} 次在更早" + (f"（{older}）" if older else "")
    return text


def _formatted_measurement(value, unit):
    if unit == "%":
        return f"{value:,.1f}%"
    if unit == "毫秒":
        return f"{value:,.1f} 毫秒"
    return f"{value:,.0f} {unit}"


def _customer_fact(finding: DeepFinding) -> str:
    original = customer_prose(_specific_fact(finding) or finding.finding)
    if finding.presentation_group == "task_window":
        period = occurrence_period(finding.first_occurred_utc, finding.last_occurred_utc)
        return f"{period}。{original}" if period else original
    rows = finding.occurrences
    if finding.rule_id == "NET-DEEP-004" and rows and all(row.comparison_rows for row in rows):
        if len(rows) == 1 and rows[0].host:
            return f"采集时 {rows[0].host.display_ref} 的 {rows[0].object_name} 在集群成员主机上的配置不一致。"
        return f"采集时有 {len(rows):,} 个共享网络的配置不一致，逐主机配置见明细。"
    if finding.rule_id == "NET-DEEP-003" and rows and all(row.detail for row in rows):
        return f"采集时有 {len(rows):,} 个主机与交换机组合的物理上联少于 2 条。"
    if (finding.category == DeepCategory.CURRENT_RISK and finding.still_present is True and rows
            and all(row.versions and re.fullmatch(r"vmnic\d+", row.object_name, re.I) for row in rows)):
        context = "".join(
            f"{item.host_name} 记录到{item.title} {item.count:,} 次，{occurrence_period(item.first_utc, item.last_utc)}。"
            for item in finding.related_occurrences if item.anchor_utc is None
        )
        return f"采集时在 {len(rows):,} 块网卡上发现「{finding.title}」涉及的驱动版本。{context}"
    if finding.category != DeepCategory.HISTORICAL_HEALTH or finding.still_present is None:
        return original
    period = occurrence_period(finding.first_occurred_utc, finding.last_occurred_utc)
    if not rows or not period:
        return original
    events = {event for row in rows for event in row.event_ids}
    count = len(events) + sum(row.count or 0 for row in rows if not row.event_ids)
    counts = merge_window_counts([row.count_window for row in rows], total=count)
    if len(rows) == 1:
        row = rows[0]
        target = row.object_name or row.entity.display_ref or "对应对象"
        if row.host and row.host.display_ref and row.host.display_ref != target:
            target = f"{row.host.display_ref} / {target}"
    else:
        target = f"{len(rows):,} 个对象"
    if finding.rule_id == "CL-DEEP-010" and count:
        label = f"在 {target} 记录到「{finding.title}」，共 {count:,} 条告警状态记录"
    else:
        label = f"在 {target} 记录到「{finding.title}」" + (f"{'共 ' if counts else ''}{count:,} 次" if count else "")
    parts = [label, occurrence_peak(rows)]
    if counts:
        parts.append(count_window_text(counts))
    if finding.rule_id == "COMPUTE-DEEP-001":
        reasons = list(dict.fromkeys(f"{row.object_name} 的错误记录显示{row.detail}" for row in rows if row.detail))
        parts.extend(reasons[:3])
    if finding.still_present:
        parts.append(period)
        if finding.presence_method.startswith("state:"):
            parts.append("采集时仍存在")
        elif not counts and finding.presence_method in {"recent", "latest_recorded_migration_failed"}:
            parts.append("最近一次记录在最近 7 天内")
    return "，".join(filter(None, parts)) + "。"


def customer_finding(finding: DeepFinding) -> DeepFinding:
    evidence = []
    for item in finding.evidence:
        summary = dict(item.value_summary)
        text = str(summary.get("summary") or "")
        if text == finding.fact or text.startswith(_GENERIC_EVIDENCE):
            summary.pop("summary", None)
        elif text:
            summary["summary"] = customer_prose(text)
        value = summary.get("value")
        if isinstance(value, dict):
            summary["value"] = {
                key: count for key, count in value.items()
                if not ((key == "count" or key.endswith("_count")) and type(count) in {int, float} and count == 0)
            }
        evidence.append(item.model_copy(update={"value_summary": summary}))
    fact = _customer_fact(finding)
    meaning = finding.meaning or MEANINGS.get(finding.rule_id, "")
    if finding.title == "虚拟机电源操作失败":
        meaning = MEANINGS["COMPUTE-DEEP-002"]
    return finding.model_copy(update={
        "fact": fact, "finding": fact,
        "meaning": customer_prose(meaning),
        "verification_guidance": customer_prose(finding.verification_guidance) or f"在 vCenter 查看「{finding.title}」涉及的对象。",
        "evidence": evidence, "diagnosis_boundary": "", "disconfirming_conditions": [],
        "impact_text": "" if finding.impact_text in _GENERAL_IMPACT else customer_prose(finding.impact_text),
    })


def customer_report_payload(report: DeepReport, dataset_id: str) -> dict:
    report_data = report.model_dump(mode="json")
    report_data["boundary_statement"] = ""
    report_data["analysis_provenance"].pop("boundary", None)
    return {"report": report_data, "dataset_id": dataset_id}
