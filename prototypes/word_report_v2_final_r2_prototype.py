from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT

from word_report_v2_final_prototype import (
    BANNED_TERMS,
    DELETED_HEADINGS,
    REQUIRED_HEADINGS,
    classify_final_finding,
    final_cover,
    risk_order,
    risk_sentence,
)
from word_report_v2_prototype import (
    ROOT,
    SOURCE_JSON,
    TYPE_LABELS,
    add_bullets,
    add_heading,
    add_paragraph,
    add_table,
    asset_details,
    asset_summary,
    clean_text,
    fmt,
    set_cell_text,
    set_document_style,
    shade_cell,
    unique_datacenters,
)
from word_report_v2_slim_prototype import (
    appendix_assets_only,
    build_slim_charts,
    current_state_section,
    follow_up_section,
)


OUTPUT_DOCX = ROOT / "out" / "word-report-v2-prototype-final-r2.docx"
DESKTOP_DOCX = Path.home() / "Desktop" / "VStackLens-Word-V2-Prototype-Final-R2.docx"
MAX_SUMMARY_ROWS = 20
MAX_DETAIL_ROWS = 10

LEVEL_FILL = {
    "P1": "C00000",
    "P2": "F4B183",
    "P3": "FFD966",
    "P4": "D9EAF7",
}


def load_data() -> dict[str, Any]:
    if not SOURCE_JSON.exists():
        raise FileNotFoundError(f"missing source report data: {SOURCE_JSON}")
    return json.loads(SOURCE_JSON.read_text(encoding="utf-8"))


def executive_summary(doc: Document, data: dict[str, Any]) -> None:
    add_heading(doc, "1. 执行摘要", 1)
    add_heading(doc, "1.1 巡检报告概述", 2)
    add_paragraph(
        doc,
        (
            "本健康检查报告记录了 vSphere 虚拟化平台在当前时点的整体健康状况。"
            "检查内容覆盖平台配置、运行状态、容量使用、可用性、安全配置、证书与授权等方面。"
            "报告重点呈现当前环境状态、建议关注事项和后续处理建议，便于客户结合运维计划开展持续优化。"
        ),
    )

    add_heading(doc, "1.2 评估等级说明", 2)
    add_table(
        doc,
        ["等级", "说明"],
        [
            ["P1", "建议优先关注，通常涉及可用性、安全、容量或关键配置风险"],
            ["P2", "建议纳入近期优化计划"],
            ["P3", "建议结合日常运维持续优化"],
            ["P4", "建议持续观察或作为配置规范参考"],
        ],
        widths=[2.0, 12.0],
    )

    add_heading(doc, "1.3 检查对象概览", 2)
    summary = asset_summary(data)
    add_table(
        doc,
        ["vCenter", "数据中心", "集群", "ESXi 主机", "Datastore", "虚拟机"],
        [
            [
                summary.get("vCenter", 0),
                len(unique_datacenters(data)),
                summary.get("ClusterComputeResource", 0),
                summary.get("HostSystem", 0),
                summary.get("Datastore", 0),
                summary.get("VirtualMachine", 0),
            ]
        ],
        widths=[2.2, 2.2, 2.2, 2.4, 2.4, 2.2],
    )

    add_heading(doc, "1.4 检查结果汇总", 2)
    aggregated = aggregate_risks(data.get("findings") or [])
    risk = data.get("risk_summary", {}) or {}
    counts = {level: int(risk.get(level, 0)) for level in ["P1", "P2", "P3", "P4"]}
    total = sum(counts.values())
    add_paragraph(
        doc,
        (
            f"本次 vSphere 环境健康检查共识别 {total} 项建议关注事项，"
            f"其中 P1 {counts['P1']} 项、P2 {counts['P2']} 项、P3 {counts['P3']} 项、P4 {counts['P4']} 项。"
            "检查结果汇总如下："
        ),
    )
    rows = summary_rows(aggregated)
    add_issue_summary_table(doc, rows[:MAX_SUMMARY_ROWS])
    if len(rows) > MAX_SUMMARY_ROWS:
        add_paragraph(doc, "其余建议关注事项请参见后续风险详情章节。")


def summary_rows(items: list[dict[str, Any]]) -> list[list[str]]:
    rows = []
    for index, item in enumerate(sorted(items, key=lambda row: (risk_order(row["level"]), row["category"], row["title"])), start=1):
        rows.append([str(index), item["level"], item["category"].replace(" 类", ""), item["title"]])
    return rows


def add_issue_summary_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    headers = ["序号", "等级", "分类", "问题描述"]
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for idx, header in enumerate(headers):
        set_cell_text(table.rows[0].cells[idx], header, bold=True)
        shade_cell(table.rows[0].cells[idx], "D9EAF7")
    for row in rows:
        cells = table.add_row().cells
        for idx, value in enumerate(row):
            set_cell_text(cells[idx], value)
        shade_cell(cells[1], LEVEL_FILL.get(row[1], "D9EAF7"))
    for table_row in table.rows:
        for cell in table_row.cells:
            cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    doc.add_paragraph()


def risk_detail_section(doc: Document, data: dict[str, Any]) -> None:
    aggregated = aggregate_risks(data.get("findings") or [])
    if not aggregated:
        return
    category_numbers = {
        "vCenter 类": "3.1",
        "主机类": "3.2",
        "存储类": "3.3",
        "虚拟机类": "3.4",
        "网络类": "3.5",
        "vSAN 类": "3.6",
    }
    by_category: dict[str, list[dict[str, Any]]] = {}
    for item in aggregated:
        by_category.setdefault(item["category"], []).append(item)

    add_heading(doc, "3. 风险详情", 1)
    for category, number in category_numbers.items():
        items = by_category.get(category, [])
        if not items:
            continue
        add_heading(doc, f"{number} {category}", 2)
        for index, item in enumerate(sorted(items, key=lambda row: (risk_order(row["level"]), row["title"])), start=1):
            add_heading(doc, f"{number}.{index} {item['title']}", 3)
            add_paragraph(doc, risk_sentence(item))
            table = detail_table(item)
            if table:
                headers, rows = table
                add_table(doc, headers, rows[:MAX_DETAIL_ROWS])
                if len(rows) > MAX_DETAIL_ROWS:
                    add_paragraph(doc, "其余对象建议在 HTML 报告中进一步查看。")


def aggregate_risks(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        level = clean_text(finding.get("risk_level") or "P4")
        category = classify_final_finding(finding)
        title = clean_text(finding.get("title") or finding.get("rule_name") or "风险项")
        impact = clean_text(finding.get("business_impact") or finding.get("consequence") or "可能影响日常运维稳定性。")
        suggestion = clean_text(finding.get("recommended_action_zh") or finding.get("remediation") or "建议结合实际环境评估处理。")
        key = (category, level, title, impact, suggestion)
        item = groups.setdefault(key, {"category": category, "level": level, "title": title, "impact": impact, "suggestion": suggestion, "objects": [], "findings": []})
        object_name = clean_text(finding.get("object_name"))
        if object_name and object_name not in item["objects"]:
            item["objects"].append(object_name)
        item["findings"].append(finding)
    return list(groups.values())


def detail_table(item: dict[str, Any]) -> tuple[list[str], list[list[str]]] | None:
    title = item["title"]
    findings = item.get("findings") or []
    if "红色活动告警" in title:
        return vcenter_alarm_table(findings)
    if "SSH" in title or "Shell" in title:
        return host_service_table(findings)
    if "Syslog" in title:
        return host_syslog_table(findings)
    if "物理网卡" in title or "链路异常" in title:
        return network_link_table(findings)
    if "vMotion" in title:
        return vmotion_table(findings)
    if "快照" in title:
        return snapshot_table(findings)
    if "ISO" in title:
        return iso_table(findings)
    if "VMware Tools" in title:
        return tools_table(findings, title)
    if item["category"] == "vSAN 类":
        return vsan_table(item)
    return generic_table(item)


def vcenter_alarm_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        observed = observed_detail(finding)
        for alarm in observed.get("active_red_alarms") or []:
            rows.append([
                clean_text(alarm.get("entity_name") or finding.get("object_name")),
                clean_text(alarm.get("alarm_name") or "活动告警"),
                "待确认",
                "未采集",
                clean_text(alarm.get("status") or "红色"),
            ])
    if not rows:
        rows = [[clean_text(finding.get("object_name")), "活动告警", "待确认", "未采集", "需关注"] for finding in findings]
    return ["对象", "告警内容", "确认状态", "时间", "状态"], rows


def host_service_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        host = clean_text(finding.get("object_name"))
        rows.append([host, cluster_for_host(host), "SSH/Shell", "已启用", "运行"])
    return ["ESXi主机", "所属集群", "服务名", "自启动状态", "运行状态"], rows


def host_syslog_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        host = clean_text(finding.get("object_name"))
        rows.append([host, cluster_for_host(host), "未配置远程 Syslog"])
    return ["ESXi主机", "所属集群", "状态"], rows


def network_link_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        host = clean_text(finding.get("object_name"))
        observed = observed_detail(finding)
        affected = observed.get("affected_nics") or []
        details = observed.get("link_speed_detail") or []
        by_nic = {clean_text(item.get("device") or item.get("name")): item for item in details if isinstance(item, dict)}
        for nic in affected or ["未识别网卡"]:
            nic_name = clean_text(nic)
            detail = by_nic.get(nic_name, {})
            rows.append([host, nic_name, clean_text(detail.get("link_state") or "异常"), fmt(detail.get("speed_mbps"), "未采集"), "建议核对物理链路和交换机端口"])
    return ["ESXi主机", "网卡", "链路状态", "速率", "说明"], rows


def vmotion_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        observed = observed_detail(finding)
        cluster = clean_text(observed.get("cluster_name") or finding.get("object_name"))
        for host in observed.get("missing_vmotion_hosts") or []:
            rows.append([clean_text(host), cluster, "未配置可用 vMotion 网络", "建议补齐 VMkernel 网络并验证迁移连通性"])
    if not rows:
        rows = [[clean_text(finding.get("object_name")), "未采集", "需关注", item_suggestion(finding)] for finding in findings]
    return ["ESXi主机", "所属集群", "当前状态", "建议"], rows


def snapshot_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        rows.append([clean_text(finding.get("object_name")), "已检测到快照", "未采集", "未采集"])
    return ["虚拟机名称", "快照名称", "快照大小", "创建时间"], rows


def iso_table(findings: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    rows = [[clean_text(finding.get("object_name")), "已挂载 ISO 镜像"] for finding in findings]
    return ["虚拟机名称", "ISO镜像"], rows


def tools_table(findings: list[dict[str, Any]], title: str) -> tuple[list[str], list[list[str]]]:
    rows = []
    for finding in findings:
        if "未运行" in title:
            rows.append([clean_text(finding.get("object_name")), "已安装", "未运行"])
        elif "未安装" in title:
            rows.append([clean_text(finding.get("object_name")), "未安装", "未运行"])
        else:
            rows.append([clean_text(finding.get("object_name")), "版本需关注", "未采集"])
    return ["虚拟机名称", "Tools 状态", "运行状态"], rows


def vsan_table(item: dict[str, Any]) -> tuple[list[str], list[list[str]]]:
    rows = [[name, item["level"], item["suggestion"]] for name in item.get("objects") or []]
    return ["对象", "状态", "说明"], rows


def generic_table(item: dict[str, Any]) -> tuple[list[str], list[list[str]]]:
    rows = [[name, item["level"], item["suggestion"]] for name in item.get("objects") or []]
    return ["对象", "当前状态", "建议"], rows


def observed_detail(finding: dict[str, Any]) -> dict[str, Any]:
    raw = finding.get("raw_evidence") or {}
    return raw.get("observed_detail") or finding.get("observed_detail") or {}


def item_suggestion(finding: dict[str, Any]) -> str:
    return clean_text(finding.get("recommended_action_zh") or finding.get("remediation") or "建议结合实际环境评估处理。")


def cluster_for_host(host_name: str) -> str:
    data = load_data()
    for host in asset_details(data, "HostSystem"):
        if clean_text(host.get("object_name")) == host_name:
            location = clean_text(host.get("asset_location"))
            parts = [part.strip() for part in location.split("/") if part.strip()]
            return parts[-1] if parts else "未识别"
    return "未识别"


def verify_docx(path: Path) -> dict[str, Any]:
    doc = Document(path)
    headings = [paragraph.text.strip() for paragraph in doc.paragraphs if paragraph.style.name.startswith("Heading") and paragraph.text.strip()]
    parts = [paragraph.text for paragraph in doc.paragraphs if paragraph.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            parts.extend(cell.text for cell in row.cells if cell.text.strip())
    text = "\n".join(parts)

    banned_found = [term for term in BANNED_TERMS if term in text]
    missing = [heading for heading in REQUIRED_HEADINGS if heading not in headings]
    deleted = [heading for heading in DELETED_HEADINGS if heading in headings]
    appendix_headings = [heading for heading in headings if heading.startswith("5.")]
    if banned_found:
        raise RuntimeError("banned terms found in R2 prototype: " + ", ".join(banned_found))
    if missing:
        raise RuntimeError("required headings missing: " + ", ".join(missing))
    if deleted or any(heading.startswith("1.5") for heading in headings):
        raise RuntimeError("deleted headings still present")
    if appendix_headings != ["5. 附录", "5.1 资产清单"]:
        raise RuntimeError("appendix should only contain asset inventory, got: " + ", ".join(appendix_headings))
    if not has_issue_summary_table(doc):
        raise RuntimeError("missing issue summary table in section 1.4")
    return {"headings": headings, "tables": len(doc.tables), "inline_shapes": len(doc.inline_shapes)}


def has_issue_summary_table(doc: Document) -> bool:
    expected = ["序号", "等级", "分类", "问题描述"]
    for table in doc.tables:
        headers = [cell.text.strip() for cell in table.rows[0].cells]
        if headers == expected:
            return True
    return False


def build() -> tuple[Path, Path, dict[str, Any]]:
    data = load_data()
    charts = build_slim_charts(data)
    OUTPUT_DOCX.parent.mkdir(parents=True, exist_ok=True)

    doc = Document()
    set_document_style(doc)
    final_cover(doc, data)
    executive_summary(doc, data)
    current_state_section(doc, data, charts)
    risk_detail_section(doc, data)
    follow_up_section(doc, data)
    appendix_assets_only(doc, data)

    doc.save(OUTPUT_DOCX)
    verification = verify_docx(OUTPUT_DOCX)
    shutil.copy2(OUTPUT_DOCX, DESKTOP_DOCX)
    return OUTPUT_DOCX, DESKTOP_DOCX, verification


if __name__ == "__main__":
    output, desktop, verification = build()
    print(f"prototype={output}")
    print(f"desktop={desktop}")
    print(f"tables={verification['tables']}")
    print(f"charts={verification['inline_shapes']}")
