from __future__ import annotations

import json
import shutil
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.section import WD_SECTION_START
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Pt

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
    parse_time,
    set_document_style,
    unique_datacenters,
)
from word_report_v2_slim_prototype import (
    appendix_assets_only,
    build_slim_charts,
    current_state_section,
    follow_up_section,
)


OUTPUT_DOCX = ROOT / "out" / "word-report-v2-prototype-final.docx"
DESKTOP_DOCX = Path.home() / "Desktop" / "VStackLens-Word-V2-Prototype-Final.docx"

BANNED_TERMS = [
    "立即整改",
    "紧急整改",
    "必须整改",
    "严重威胁",
    "授权服务",
    "不可判定项",
    "无不可判定项",
    "更新域",
    "更新目录",
    "报告生成说明",
    "规则覆盖清单",
    "巡检范围",
    "风险统计",
    "主要关注方向",
]

REQUIRED_HEADINGS = [
    "1. 执行摘要",
    "1.1 巡检报告概述",
    "1.2 评估等级说明",
    "1.3 检查对象概览",
    "1.4 检查结果汇总",
    "2. 当前运行情况",
    "2.1 主机资源使用情况",
    "2.2 存储容量使用情况",
    "2.3 版本、证书与授权状态",
    "3. 风险详情",
    "4. 后续处理建议",
    "4.1 建议优先处理",
    "4.2 建议计划处理",
    "4.3 建议持续关注",
    "5. 附录",
    "5.1 资产清单",
]

DELETED_HEADINGS = [
    "1.5 主要关注方向",
    "2. 巡检范围",
    "3.1 集群 CPU 与内存使用情况",
    "3.4 虚拟机资源配置分布",
    "4. 风险统计",
    "7.1 证书与授权状态",
]


def load_data() -> dict[str, Any]:
    if not SOURCE_JSON.exists():
        raise FileNotFoundError(f"missing source report data: {SOURCE_JSON}")
    return json.loads(SOURCE_JSON.read_text(encoding="utf-8"))


def final_cover(doc: Document, data: dict[str, Any]) -> None:
    customer = data.get("customer_info", {}) or {}
    info = data.get("report_info", {}) or {}
    vcenter = clean_text(customer.get("vcenter") or "")
    report_date = report_date_text(info.get("generated_at"))

    title_lines = [
        clean_text(customer.get("customer_name") or "未指定客户"),
        "vSphere 环境健康巡检报告",
        report_date,
        "摘要",
        f"针对 vCenter 环境 {vcenter} 执行的检查",
    ]
    sizes = [18, 24, 14, 14, 12]
    bold = [False, True, False, True, False]

    for idx, text in enumerate(title_lines):
        paragraph = doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        if idx == 0:
            paragraph.paragraph_format.space_before = Pt(90)
        if idx == 3:
            paragraph.paragraph_format.space_before = Pt(70)
        run = paragraph.add_run(text)
        run.bold = bold[idx]
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        run.font.size = Pt(sizes[idx])

    doc.add_section(WD_SECTION_START.NEW_PAGE)


def qn(value: str) -> str:
    from docx.oxml.ns import qn as _qn

    return _qn(value)


def report_date_text(value: str | None) -> str:
    if not value:
        return datetime.now().strftime("%Y年%m月%d日")
    text = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
        return dt.strftime("%Y年%m月%d日")
    except ValueError:
        return parse_time(value)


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
    risk = data.get("risk_summary", {}) or {}
    counts = {level: int(risk.get(level, 0)) for level in ["P1", "P2", "P3", "P4"]}
    total = sum(counts.values())
    categories = sorted(Counter(classify_final_finding(item) for item in data.get("findings", []) or []))
    category_text = "、".join(category.replace(" 类", "") for category in categories) if categories else "暂无分类数据"
    add_paragraph(
        doc,
        (
            f"本次健康检查共识别 {total} 项建议关注事项。"
            f"其中 P1 {counts['P1']} 项、P2 {counts['P2']} 项、P3 {counts['P3']} 项、P4 {counts['P4']} 项。"
            f"相关事项主要涉及 {category_text} 等类别。"
        ),
    )
    add_table(doc, ["等级", "P1", "P2", "P3", "P4", "合计"], [["数量", counts["P1"], counts["P2"], counts["P3"], counts["P4"], total]], widths=[2.2, 2.0, 2.0, 2.0, 2.0, 2.2])


def risk_detail_section(doc: Document, data: dict[str, Any]) -> None:
    findings = data.get("findings") or []
    if not findings:
        return
    grouped = aggregate_final_findings(findings)
    category_numbers = {
        "vCenter 类": "3.1",
        "主机类": "3.2",
        "存储类": "3.3",
        "虚拟机类": "3.4",
        "网络类": "3.5",
        "vSAN 类": "3.6",
    }
    add_heading(doc, "3. 风险详情", 1)
    for category, category_number in category_numbers.items():
        items = grouped.get(category, [])
        if not items:
            continue
        add_heading(doc, f"{category_number} {category}", 2)
        item_index = 1
        for item in sorted(items, key=lambda row: (risk_order(row["level"]), row["title"])):
            add_heading(doc, f"{category_number}.{item_index} {item['title']}", 3)
            add_paragraph(doc, risk_sentence(item))
            involved = involved_objects(item.get("objects", []))
            if involved:
                add_paragraph(doc, f"涉及对象：{involved}", bold_prefix="涉及对象：")
            item_index += 1


def risk_order(value: str) -> int:
    return {"P1": 0, "P2": 1, "P3": 2, "P4": 3}.get(value, 99)


def classify_final_finding(finding: dict[str, Any]) -> str:
    object_type = finding.get("object_type")
    object_name = clean_text(finding.get("object_name"))
    title = clean_text(finding.get("title") or finding.get("rule_name"))
    text = f"{title} {object_name}"
    lowered = text.lower()
    if "vsan" in lowered:
        return "vSAN 类"
    if object_type == "VirtualMachine":
        if any(keyword in text for keyword in ("网络", "网卡", "端口组")):
            return "网络类"
        return "虚拟机类"
    if object_type == "Datastore":
        return "存储类"
    if object_type == "HostSystem":
        if any(keyword in text for keyword in ("网络", "网卡", "VMkernel", "链路", "vMotion")):
            return "网络类"
        return "主机类"
    if object_type == "ClusterComputeResource":
        if any(keyword in text for keyword in ("网络", "vMotion")):
            return "网络类"
        return "vCenter 类"
    if object_type == "vCenter":
        return "vCenter 类"
    return "其他"


def aggregate_final_findings(findings: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    groups: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        level = clean_text(finding.get("risk_level") or "P4")
        category = classify_final_finding(finding)
        title = clean_text(finding.get("title") or finding.get("rule_name") or "风险项")
        impact = clean_text(finding.get("business_impact") or finding.get("consequence") or "可能影响日常运维稳定性。")
        suggestion = clean_text(finding.get("recommended_action_zh") or finding.get("remediation") or "建议结合实际环境评估处理。")
        key = (category, level, title, impact, suggestion)
        bucket = groups.setdefault(key, {"category": category, "level": level, "title": title, "impact": impact, "suggestion": suggestion, "objects": []})
        object_name = clean_text(finding.get("object_name"))
        if object_name and object_name not in bucket["objects"]:
            bucket["objects"].append(object_name)
    result: dict[str, list[dict[str, Any]]] = {}
    for item in groups.values():
        result.setdefault(item["category"], []).append(item)
    return result


def risk_sentence(item: dict[str, Any]) -> str:
    level = clean_text(item.get("level", "P4"))
    title = clean_text(item.get("title", "风险项"))
    impact = sentence(clean_text(item.get("impact") or "可能影响日常运维稳定性。"))
    suggestion = ensure_suggestion(clean_text(item.get("suggestion") or "建议结合实际环境评估处理。"))
    return f"{level}级。检测到{title}，{impact}{suggestion}"


def sentence(text: str) -> str:
    if not text:
        return ""
    if text.endswith(("。", "！", "？")):
        return text
    return text + "。"


def ensure_suggestion(text: str) -> str:
    if not text:
        return "建议结合实际环境评估处理。"
    if not text.startswith("建议"):
        text = "建议" + text
    return sentence(text)


def involved_objects(objects: list[str]) -> str:
    cleaned = [clean_text(item) for item in objects if clean_text(item)]
    if not cleaned:
        return ""
    visible = cleaned[:10]
    text = "、".join(visible)
    if len(cleaned) > 10:
        text += f" 等 {len(cleaned)} 个对象"
    return text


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
        raise RuntimeError("banned terms found in final prototype: " + ", ".join(banned_found))
    if missing:
        raise RuntimeError("required headings missing: " + ", ".join(missing))
    if deleted:
        raise RuntimeError("deleted headings still present: " + ", ".join(deleted))
    if any(heading.startswith("1.5") for heading in headings):
        raise RuntimeError("unexpected 1.5 heading exists")
    if appendix_headings != ["5. 附录", "5.1 资产清单"]:
        raise RuntimeError("appendix should only contain asset inventory, got: " + ", ".join(appendix_headings))
    risk_tables = [heading for heading in headings if heading.startswith("3.")]
    if not risk_tables:
        raise RuntimeError("risk detail headings missing")
    return {"headings": headings, "tables": len(doc.tables), "inline_shapes": len(doc.inline_shapes)}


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
