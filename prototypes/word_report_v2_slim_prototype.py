from __future__ import annotations

import json
import shutil
from collections import Counter
from pathlib import Path
from typing import Any

from docx import Document

from word_report_v2_prototype import (
    ROOT,
    SOURCE_JSON,
    TYPE_LABELS,
    add_bullets,
    add_chart,
    add_heading,
    add_table,
    aggregate_findings,
    asset_details,
    chart_bar,
    chart_horizontal,
    classify_finding,
    clean_text,
    cluster_from_location,
    cover,
    dedupe_suggestions,
    fmt,
    fmt_percent,
    has_vsan,
    license_days_label,
    section_1,
    set_document_style,
)


OUTPUT_DOCX = ROOT / "out" / "word-report-v2-prototype-slim.docx"
DESKTOP_DOCX = Path.home() / "Desktop" / "VStackLens-Word-V2-Prototype-Slim.docx"
ASSET_DIR = ROOT / "out" / "word-report-v2-slim-assets"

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
]

DELETED_HEADINGS = [
    "2. 巡检范围",
    "2.1 vCenter 与数据中心",
    "2.2 集群、主机、存储与虚拟机",
    "2.3 证书与授权核验范围",
    "3.1 集群 CPU 与内存使用情况",
    "3.4 虚拟机资源配置分布",
    "4. 风险统计",
    "4.1 按风险等级统计",
    "4.2 按对象类型统计",
    "4.3 按风险类别统计",
    "7.1 证书与授权状态",
]

REQUIRED_HEADINGS = [
    "1. 执行摘要",
    "1.1 巡检概况",
    "1.2 风险概览",
    "1.3 建议优先关注事项",
    "2. 当前运行情况",
    "2.1 主机资源使用情况",
    "2.2 存储容量使用情况",
    "2.3 版本、证书与授权状态",
    "3. 风险详情",
    "4. 后续处理建议",
    "5. 附录",
    "5.1 资产清单",
]


def load_data() -> dict[str, Any]:
    if not SOURCE_JSON.exists():
        raise FileNotFoundError(f"missing source report data: {SOURCE_JSON}")
    return json.loads(SOURCE_JSON.read_text(encoding="utf-8"))


def build_slim_charts(data: dict[str, Any]) -> dict[str, Path]:
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    for old in ASSET_DIR.glob("*.png"):
        old.unlink()

    risk = data.get("risk_summary", {}) or {}
    risk_path = ASSET_DIR / "risk-levels-slim.png"
    chart_bar(
        risk_path,
        "风险等级分布",
        ["P1", "P2", "P3", "P4"],
        [int(risk.get(key, 0)) for key in ["P1", "P2", "P3", "P4"]],
    )

    stores = []
    for item in asset_details(data, "Datastore"):
        props = item.get("properties") or {}
        if props.get("used_percent") is not None:
            stores.append((item.get("object_name", ""), float(props.get("used_percent"))))
    stores = sorted(stores, key=lambda pair: pair[1], reverse=True)[:10]
    storage_path = ASSET_DIR / "datastore-used-slim.png"
    chart_horizontal(storage_path, "Datastore 容量使用率", [name for name, _ in stores], [value for _, value in stores])

    return {"risk": risk_path, "storage": storage_path}


def current_state_section(doc: Document, data: dict[str, Any], charts: dict[str, Path]) -> None:
    add_heading(doc, "2. 当前运行情况", 1)
    hosts = asset_details(data, "HostSystem")
    if hosts:
        add_heading(doc, "2.1 主机资源使用情况", 2)
        rows = []
        for item in hosts:
            props = item.get("properties") or {}
            rows.append(
                [
                    item.get("object_name", ""),
                    cluster_from_location(item.get("asset_location", "")),
                    host_state_label(props.get("connection_state")),
                    fmt_percent(props.get("cpu_usage_avg")),
                    fmt_percent(props.get("memory_usage_avg")),
                    host_attention(props),
                ]
            )
        add_table(doc, ["主机", "所属集群", "运行状态", "CPU 使用率", "内存使用率", "关注点"], rows, widths=[3.0, 3.0, 2.2, 2.2, 2.2, 4.5])

    stores = asset_details(data, "Datastore")
    if stores:
        add_heading(doc, "2.2 存储容量使用情况", 2)
        rows = []
        for item in sorted(stores, key=lambda row: (row.get("properties") or {}).get("used_percent") or 0, reverse=True):
            props = item.get("properties") or {}
            rows.append(
                [
                    item.get("object_name", ""),
                    fmt(props.get("datastore_filesystem_type")),
                    fmt_percent(props.get("used_percent")),
                    fmt_percent(props.get("free_percent")),
                    "可访问" if props.get("accessible") else "不可访问",
                    storage_attention(props),
                ]
            )
        add_chart(doc, charts["storage"], width=13.5)
        add_table(doc, ["Datastore", "类型", "已用", "剩余", "状态", "关注点"], rows, widths=[3.4, 1.8, 1.8, 1.8, 2.0, 5.0])

    version_rows = version_certificate_license_rows(data)
    if version_rows:
        add_heading(doc, "2.3 版本、证书与授权状态", 2)
        add_table(doc, ["对象", "版本/产品", "证书状态", "授权状态", "说明"], version_rows, widths=[3.5, 4.0, 3.2, 3.0, 4.0])

    if has_vsan(data):
        rows = vsan_rows(data)
        if rows:
            add_heading(doc, "2.4 vSAN 状态", 2)
            add_table(doc, ["对象", "当前状态", "说明"], rows, widths=[4.0, 4.0, 8.0])


def host_state_label(value: Any) -> str:
    mapping = {
        "connected": "正常连接",
        "disconnected": "连接断开",
        "notResponding": "无响应",
    }
    return mapping.get(str(value), fmt(value))


def host_attention(props: dict[str, Any]) -> str:
    items = []
    if props.get("ssh_running"):
        items.append("SSH/Shell 入口需定期复核")
    if props.get("syslog_configured") is False:
        items.append("日志外送配置需关注")
    if props.get("physical_nic_link_issue_count"):
        items.append("网络链路状态需关注")
    if props.get("storage_path_dead_count"):
        items.append("存储路径状态需关注")
    return "；".join(items) if items else "状态正常"


def storage_attention(props: dict[str, Any]) -> str:
    used = props.get("used_percent")
    try:
        used_number = float(used)
    except (TypeError, ValueError):
        used_number = None
    if props.get("accessible") is False:
        return "访问状态需关注"
    if used_number is not None and used_number >= 80:
        return "建议持续观察容量增长"
    if props.get("thin_provisioning_overcommit_ratio"):
        return "Thin Provisioning 使用需定期复核"
    return "状态正常"


def version_certificate_license_rows(data: dict[str, Any]) -> list[list[str]]:
    rows: list[list[str]] = []
    for item in asset_details(data, "vCenter"):
        props = item.get("properties") or {}
        rows.append(
            [
                f"vCenter {item.get('object_name', '')}",
                f"vCenter {fmt(props.get('version'))} / Build {fmt(props.get('build'))}",
                certificate_label(props.get("certificate_days_remaining")),
                license_days_label(props.get("license_days_remaining")),
                status_summary(props.get("certificate_days_remaining"), props.get("license_days_remaining")),
            ]
        )
    for item in asset_details(data, "HostSystem"):
        props = item.get("properties") or {}
        rows.append(
            [
                f"ESXi {item.get('object_name', '')}",
                fmt(props.get("host_license_name"), "未采集产品信息"),
                certificate_label(props.get("host_certificate_days_remaining")),
                license_days_label(props.get("host_license_expiration_days")),
                status_summary(props.get("host_certificate_days_remaining"), props.get("host_license_expiration_days")),
            ]
        )
    return rows


def certificate_label(value: Any) -> str:
    if value is None:
        return "未采集"
    try:
        return f"证书剩余 {int(value)} 天"
    except (TypeError, ValueError):
        return fmt(value)


def status_summary(certificate_days: Any, license_days: Any) -> str:
    cert_ok = days_ok(certificate_days, threshold=90)
    lic_ok = days_ok(license_days, threshold=30)
    if cert_ok and lic_ok:
        return "状态正常"
    return "建议定期复核"


def days_ok(value: Any, threshold: int) -> bool:
    try:
        return int(value) >= threshold
    except (TypeError, ValueError):
        return False


def vsan_rows(data: dict[str, Any]) -> list[list[str]]:
    rows: list[list[str]] = []
    for item in asset_details(data, "ClusterComputeResource"):
        if "vsan" in (item.get("object_name") or "").lower():
            props = item.get("properties") or {}
            rows.append(
                [
                    f"集群 {item.get('object_name')}",
                    f"主机数 {props.get('host_count', 0)}",
                    f"CPU 平均使用率 {fmt_percent(props.get('cluster_cpu_usage_avg'))}；vMotion 覆盖主机 {props.get('vmotion_enabled_host_count', 0)} 台",
                ]
            )
    for item in asset_details(data, "Datastore"):
        props = item.get("properties") or {}
        if "vsan" in (item.get("object_name") or "").lower() or str(props.get("datastore_filesystem_type", "")).lower() == "vsan":
            rows.append(
                [
                    f"Datastore {item.get('object_name')}",
                    f"容量使用 {fmt_percent(props.get('used_percent'))}",
                    f"剩余容量 {fmt_percent(props.get('free_percent'))}；访问状态 {'可访问' if props.get('accessible') else '不可访问'}",
                ]
            )
    return rows


def risk_detail_section(doc: Document, data: dict[str, Any]) -> None:
    findings = data.get("findings") or []
    if not findings:
        return
    grouped = aggregate_findings(findings, data.get("customer_info", {}).get("vcenter", ""))
    ordered_categories = ["vCenter 类", "主机类", "存储类", "虚拟机类", "网络类", "vSAN 类"]
    add_heading(doc, "3. 风险详情", 1)
    index = 1
    for category in ordered_categories:
        items = grouped.get(category, [])
        if not items:
            continue
        add_heading(doc, f"3.{index} {category}", 2)
        rows = []
        for item in sorted(items, key=lambda row: (risk_order(row["level"]), row["title"])):
            objects = item["objects"]
            object_text = "、".join(objects[:6])
            if len(objects) > 6:
                object_text += f" 等 {len(objects)} 个对象"
            description = item["title"]
            if object_text:
                description = f"{description}（涉及对象：{object_text}）"
            rows.append([item["level"], category.replace(" 类", ""), description, item["impact"], item["suggestion"]])
        add_table(doc, ["等级", "分类", "问题描述", "影响说明", "建议"], rows, widths=[1.5, 2.0, 5.0, 5.0, 5.0])
        index += 1


def risk_order(value: str) -> int:
    return {"P1": 0, "P2": 1, "P3": 2, "P4": 3}.get(value, 99)


def follow_up_section(doc: Document, data: dict[str, Any]) -> None:
    findings = data.get("findings") or []
    add_heading(doc, "4. 后续处理建议", 1)
    p1_p2 = [item for item in findings if item.get("risk_level") in {"P1", "P2"}]
    p3 = [item for item in findings if item.get("risk_level") == "P3"]
    p4 = [item for item in findings if item.get("risk_level") == "P4"]
    if p1_p2:
        add_heading(doc, "4.1 建议优先处理", 2)
        add_bullets(doc, dedupe_suggestions(p1_p2, limit=5))
    if p3:
        add_heading(doc, "4.2 建议计划处理", 2)
        add_bullets(doc, dedupe_suggestions(p3, limit=5))
    if p4:
        add_heading(doc, "4.3 建议持续关注", 2)
        add_bullets(doc, dedupe_suggestions(p4, limit=5) + ["建议定期复核证书与授权状态，保持后续巡检结果可追踪。"])


def appendix_assets_only(doc: Document, data: dict[str, Any]) -> None:
    assets = data.get("asset_inventory", {}).get("details", {}) or {}
    rows = []
    for key in ["vCenter", "ClusterComputeResource", "HostSystem", "Datastore", "VirtualMachine"]:
        for item in assets.get(key, []) or []:
            rows.append(
                [
                    TYPE_LABELS.get(key, key),
                    clean_text(item.get("object_name")),
                    clean_text(item.get("asset_location") or item.get("object_path")),
                ]
            )
    if not rows:
        return
    add_heading(doc, "5. 附录", 1)
    add_heading(doc, "5.1 资产清单", 2)
    add_table(doc, ["资产类型", "名称", "位置"], rows, widths=[3.0, 4.0, 9.0])


def verify_docx(path: Path) -> dict[str, Any]:
    doc = Document(path)
    headings = [paragraph.text.strip() for paragraph in doc.paragraphs if paragraph.style.name.startswith("Heading") and paragraph.text.strip()]
    parts = [paragraph.text for paragraph in doc.paragraphs if paragraph.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            parts.extend(cell.text for cell in row.cells if cell.text.strip())
    text = "\n".join(parts)
    banned_found = [term for term in BANNED_TERMS if term in text]
    deleted_found = [heading for heading in DELETED_HEADINGS if heading in headings]
    required_missing = [heading for heading in REQUIRED_HEADINGS if heading not in headings]
    appendix_headings = [heading for heading in headings if heading.startswith("5.")]
    if banned_found:
        raise RuntimeError("banned terms found in slim prototype: " + ", ".join(banned_found))
    if deleted_found:
        raise RuntimeError("deleted headings still present: " + ", ".join(deleted_found))
    if required_missing:
        raise RuntimeError("required headings missing: " + ", ".join(required_missing))
    if appendix_headings != ["5. 附录", "5.1 资产清单"]:
        raise RuntimeError("appendix should only contain asset inventory, got: " + ", ".join(appendix_headings))
    return {"headings": headings, "tables": len(doc.tables), "inline_shapes": len(doc.inline_shapes)}


def build() -> tuple[Path, Path, dict[str, Any]]:
    data = load_data()
    OUTPUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    charts = build_slim_charts(data)

    doc = Document()
    set_document_style(doc)
    cover(doc, data)
    section_1(doc, data, charts)
    current_state_section(doc, data, charts)
    risk_detail_section(doc, data)
    follow_up_section(doc, data)
    appendix_assets_only(doc, data)

    doc.save(OUTPUT_DOCX)
    result = verify_docx(OUTPUT_DOCX)
    shutil.copy2(OUTPUT_DOCX, DESKTOP_DOCX)
    return OUTPUT_DOCX, DESKTOP_DOCX, result


if __name__ == "__main__":
    output, desktop, verification = build()
    print(f"prototype={output}")
    print(f"desktop={desktop}")
    print(f"tables={verification['tables']}")
    print(f"charts={verification['inline_shapes']}")
