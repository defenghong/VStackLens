from __future__ import annotations

import json
import shutil
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from docx import Document  # noqa: E402
from docx.enum.section import WD_SECTION_START  # noqa: E402
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT  # noqa: E402
from docx.enum.text import WD_ALIGN_PARAGRAPH  # noqa: E402
from docx.oxml import OxmlElement  # noqa: E402
from docx.oxml.ns import qn  # noqa: E402
from docx.shared import Cm, Pt, RGBColor  # noqa: E402


ROOT = Path(__file__).resolve().parents[1]
SOURCE_JSON = ROOT / "out" / "real-vcenter-word-report.inspection_result.json"
OUTPUT_DOCX = ROOT / "out" / "word-report-v2-prototype.docx"
DESKTOP_DOCX = Path.home() / "Desktop" / "VStackLens-Word-V2-Prototype.docx"
ASSET_DIR = ROOT / "out" / "word-report-v2-assets"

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
]

RISK_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
TYPE_LABELS = {
    "vCenter": "vCenter",
    "ClusterComputeResource": "集群",
    "HostSystem": "ESXi 主机",
    "Datastore": "Datastore",
    "VirtualMachine": "虚拟机",
}


def load_data() -> dict[str, Any]:
    if not SOURCE_JSON.exists():
        raise FileNotFoundError(f"missing source report data: {SOURCE_JSON}")
    return json.loads(SOURCE_JSON.read_text(encoding="utf-8"))


def clean_text(value: Any) -> str:
    text = "" if value is None else str(value)
    replacements = {
        "立即整改": "建议优先关注",
        "紧急整改": "建议优先关注",
        "必须整改": "建议评估处理",
        "严重威胁": "可能影响",
        "授权服务": "授权状态",
        "不可判定项": "数据缺口",
        "无不可判定项": "暂无数据缺口",
        "更新域": "刷新目录",
        "更新目录": "刷新目录",
        "报告生成说明": "说明",
        "规则覆盖清单": "检查范围",
        "整改": "处理",
    }
    for old, new in replacements.items():
        text = text.replace(old, new)
    return text.strip()


def fmt(value: Any, default: str = "未采集") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return "是" if value else "否"
    if isinstance(value, float):
        return f"{value:.2f}".rstrip("0").rstrip(".")
    return clean_text(value)


def fmt_percent(value: Any) -> str:
    if value is None or value == "":
        return "未采集"
    try:
        return f"{float(value):.1f}%"
    except (TypeError, ValueError):
        return fmt(value)


def parse_time(value: str | None) -> str:
    if not value:
        return "未记录"
    text = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return clean_text(value)


def set_cell_text(cell: Any, text: Any, bold: bool = False) -> None:
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    paragraph = cell.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.LEFT
    run = paragraph.add_run(clean_text(text))
    run.bold = bold
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    run.font.size = Pt(9)


def add_table(doc: Document, headers: list[str], rows: list[list[Any]], widths: list[float] | None = None) -> None:
    if not rows:
        return
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    header_cells = table.rows[0].cells
    for idx, header in enumerate(headers):
        set_cell_text(header_cells[idx], header, bold=True)
        shade_cell(header_cells[idx], "D9EAF7")
    for row in rows:
        cells = table.add_row().cells
        for idx, value in enumerate(row):
            set_cell_text(cells[idx], value)
    if widths:
        for row in table.rows:
            for idx, width in enumerate(widths[: len(row.cells)]):
                row.cells[idx].width = Cm(width)
    doc.add_paragraph()


def shade_cell(cell: Any, fill: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:fill"), fill)
    tc_pr.append(shd)


def set_document_style(doc: Document) -> None:
    section = doc.sections[0]
    section.top_margin = Cm(1.8)
    section.bottom_margin = Cm(1.8)
    section.left_margin = Cm(2.0)
    section.right_margin = Cm(2.0)
    styles = doc.styles
    normal = styles["Normal"]
    normal.font.name = "Microsoft YaHei"
    normal._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    normal.font.size = Pt(10.5)
    for name in ("Heading 1", "Heading 2", "Heading 3"):
        style = styles[name]
        style.font.name = "Microsoft YaHei"
        style._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        style.font.color.rgb = RGBColor(31, 78, 121)


def add_heading(doc: Document, title: str, level: int) -> None:
    paragraph = doc.add_heading(clean_text(title), level=level)
    for run in paragraph.runs:
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")


def add_paragraph(doc: Document, text: str, bold_prefix: str | None = None) -> None:
    paragraph = doc.add_paragraph()
    paragraph.paragraph_format.space_after = Pt(4)
    cleaned = clean_text(text)
    if bold_prefix and cleaned.startswith(bold_prefix):
        run = paragraph.add_run(bold_prefix)
        run.bold = True
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        rest = paragraph.add_run(cleaned[len(bold_prefix) :])
        rest.font.name = "Microsoft YaHei"
        rest._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
        return
    run = paragraph.add_run(cleaned)
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")


def add_bullets(doc: Document, items: list[str]) -> None:
    for item in items:
        paragraph = doc.add_paragraph(style="List Bullet")
        run = paragraph.add_run(clean_text(item))
        run.font.name = "Microsoft YaHei"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")


def asset_details(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    return data.get("asset_inventory", {}).get("details", {}).get(key, []) or []


def asset_summary(data: dict[str, Any]) -> dict[str, int]:
    return data.get("asset_inventory", {}).get("summary", {}) or {}


def unique_datacenters(data: dict[str, Any]) -> list[str]:
    values: set[str] = set()
    for items in data.get("asset_inventory", {}).get("details", {}).values():
        for item in items:
            path = item.get("asset_location") or item.get("object_path") or ""
            parts = [part.strip() for part in str(path).split("/") if part.strip()]
            if len(parts) >= 2:
                values.add(parts[1])
    return sorted(values)


def has_vsan(data: dict[str, Any]) -> bool:
    clusters = asset_details(data, "ClusterComputeResource")
    datastores = asset_details(data, "Datastore")
    cluster_hit = any("vsan" in (item.get("object_name") or "").lower() for item in clusters)
    datastore_hit = any(
        "vsan" in (item.get("object_name") or "").lower()
        or str((item.get("properties") or {}).get("datastore_filesystem_type", "")).lower() == "vsan"
        for item in datastores
    )
    return cluster_hit or datastore_hit


def classify_finding(finding: dict[str, Any], vcenter_name: str = "") -> str:
    text = " ".join(
        clean_text(finding.get(key))
        for key in ("title", "rule_name", "object_type", "object_name", "business_impact", "technical_impact")
    )
    object_type = finding.get("object_type")
    lowered = text.lower()
    if "vsan" in lowered:
        return "vSAN 类"
    if any(keyword in text for keyword in ("网络", "网卡", "vMotion", "VMkernel", "链路", "端口组")):
        return "网络类"
    if object_type == "Datastore" or any(keyword in text for keyword in ("存储", "Datastore", "路径", "容量")):
        return "存储类"
    if object_type == "VirtualMachine":
        return "虚拟机类"
    if object_type == "HostSystem":
        return "主机类"
    if object_type == "ClusterComputeResource":
        return "vCenter 类"
    if object_type == "vCenter" or finding.get("object_name") == vcenter_name:
        return "vCenter 类"
    return "其他"


def chart_bar(path: Path, title: str, labels: list[str], values: list[int], color: str = "#2f6f9f") -> None:
    if not labels:
        return
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimSun", "Arial Unicode MS", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False
    fig, ax = plt.subplots(figsize=(6.0, 3.2), dpi=160)
    bars = ax.bar(labels, values, color=color)
    ax.set_title(title)
    ax.set_ylabel("数量")
    ax.spines[["top", "right"]].set_visible(False)
    for bar, value in zip(bars, values, strict=False):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height(), str(value), ha="center", va="bottom", fontsize=9)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def chart_horizontal(path: Path, title: str, labels: list[str], values: list[float]) -> None:
    if not labels:
        return
    plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimSun", "Arial Unicode MS", "DejaVu Sans"]
    plt.rcParams["axes.unicode_minus"] = False
    fig, ax = plt.subplots(figsize=(6.5, max(3.0, 0.35 * len(labels))), dpi=160)
    ax.barh(labels, values, color="#70ad47")
    ax.set_title(title)
    ax.set_xlabel("使用率")
    ax.set_xlim(0, max(100, max(values) + 10))
    ax.spines[["top", "right"]].set_visible(False)
    for y, value in enumerate(values):
        ax.text(value + 1, y, f"{value:.1f}%", va="center", fontsize=8)
    fig.tight_layout()
    fig.savefig(path, bbox_inches="tight")
    plt.close(fig)


def add_chart(doc: Document, path: Path, width: float = 14.0) -> None:
    if path.exists():
        paragraph = doc.add_paragraph()
        paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = paragraph.add_run()
        run.add_picture(str(path), width=Cm(width))


def build_charts(data: dict[str, Any]) -> dict[str, Path]:
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    for old in ASSET_DIR.glob("*.png"):
        old.unlink()
    risk = data.get("risk_summary", {}) or {}
    risk_path = ASSET_DIR / "risk-levels.png"
    chart_bar(risk_path, "按风险等级统计", ["P1", "P2", "P3", "P4"], [int(risk.get(key, 0)) for key in ["P1", "P2", "P3", "P4"]])

    object_counts = Counter(TYPE_LABELS.get(item.get("object_type"), item.get("object_type", "其他")) for item in data.get("findings", []) or [])
    object_path = ASSET_DIR / "risk-objects.png"
    chart_bar(object_path, "按对象类型统计", list(object_counts.keys()), list(object_counts.values()), color="#5b9bd5")

    stores = []
    for item in asset_details(data, "Datastore"):
        props = item.get("properties") or {}
        if props.get("used_percent") is not None:
            stores.append((item.get("object_name", ""), float(props.get("used_percent"))))
    stores = sorted(stores, key=lambda pair: pair[1], reverse=True)[:10]
    storage_path = ASSET_DIR / "datastore-used.png"
    chart_horizontal(storage_path, "Datastore 容量使用率", [name for name, _ in stores], [value for _, value in stores])
    return {"risk": risk_path, "objects": object_path, "storage": storage_path}


def cover(doc: Document, data: dict[str, Any]) -> None:
    info = data.get("report_info", {}) or {}
    customer = data.get("customer_info", {}) or {}
    title = "VStackLens VMware 虚拟化健康检查报告"
    paragraph = doc.add_paragraph()
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER
    paragraph.paragraph_format.space_before = Pt(80)
    run = paragraph.add_run(title)
    run.bold = True
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    run.font.size = Pt(24)

    rows = [
        ["客户名称", fmt(customer.get("customer_name"), "未指定客户")],
        ["报告名称", "VMware/vSphere 健康检查报告"],
        ["vCenter 地址", fmt(customer.get("vcenter"))],
        ["巡检时间", parse_time(info.get("generated_at"))],
    ]
    doc.add_paragraph()
    add_table(doc, ["项目", "内容"], rows, widths=[4.0, 10.0])
    doc.add_section(WD_SECTION_START.NEW_PAGE)


def section_1(doc: Document, data: dict[str, Any], charts: dict[str, Path]) -> None:
    summary = asset_summary(data)
    datacenters = unique_datacenters(data)
    risk = data.get("risk_summary", {}) or {}
    add_heading(doc, "1. 执行摘要", 1)
    add_heading(doc, "1.1 巡检概况", 2)
    add_paragraph(
        doc,
        (
            f"本次巡检覆盖 {summary.get('vCenter', 0)} 个 vCenter、{len(datacenters)} 个数据中心、"
            f"{summary.get('ClusterComputeResource', 0)} 个集群、{summary.get('HostSystem', 0)} 台 ESXi 主机、"
            f"{summary.get('Datastore', 0)} 个 Datastore、{summary.get('VirtualMachine', 0)} 台虚拟机。"
            "本报告为 vSphere 健康检查报告，重点展示运行现状、风险分布和后续关注建议。"
        ),
    )

    add_heading(doc, "1.2 风险概览", 2)
    add_table(
        doc,
        ["风险等级", "数量"],
        [[key, int(risk.get(key, 0))] for key in ["P1", "P2", "P3", "P4"]],
        widths=[4.0, 4.0],
    )
    add_chart(doc, charts["risk"], width=12.5)

    add_heading(doc, "1.3 建议优先关注事项", 2)
    add_bullets(doc, priority_suggestions(data))


def scope_section(doc: Document, data: dict[str, Any]) -> None:
    summary = asset_summary(data)
    datacenters = unique_datacenters(data)
    cert_count = len((data.get("appendix") or {}).get("certificate_license_evidence") or [])
    add_heading(doc, "2. 巡检范围", 1)
    add_heading(doc, "2.1 vCenter 与数据中心", 2)
    add_table(
        doc,
        ["范围项", "数量/状态"],
        [
            ["vCenter 数量", summary.get("vCenter", 0)],
            ["数据中心数量", len(datacenters)],
        ],
        widths=[6.0, 6.0],
    )
    add_heading(doc, "2.2 集群、主机、存储与虚拟机", 2)
    add_table(
        doc,
        ["范围项", "数量/状态"],
        [
            ["集群数量", summary.get("ClusterComputeResource", 0)],
            ["ESXi 主机数量", summary.get("HostSystem", 0)],
            ["Datastore 数量", summary.get("Datastore", 0)],
            ["VM 数量", summary.get("VirtualMachine", 0)],
            ["是否包含 vSAN", "是" if has_vsan(data) else "否"],
        ],
        widths=[6.0, 6.0],
    )
    add_heading(doc, "2.3 证书与授权核验范围", 2)
    add_table(doc, ["核验项", "状态"], [["证书与授权状态核验", "已完成" if cert_count else "未采集"]], widths=[6.0, 6.0])


def current_state_section(doc: Document, data: dict[str, Any], charts: dict[str, Path]) -> None:
    add_heading(doc, "3. 当前运行情况", 1)
    clusters = asset_details(data, "ClusterComputeResource")
    if clusters:
        add_heading(doc, "3.1 集群 CPU 与内存使用情况", 2)
        rows = []
        for item in clusters:
            props = item.get("properties") or {}
            rows.append(
                [
                    item.get("object_name", ""),
                    props.get("host_count", 0),
                    fmt_percent(props.get("cluster_cpu_usage_avg")),
                    fmt_percent(props.get("host_memory_capacity_skew_ratio")),
                    "启用" if props.get("ha_enabled") else "未启用",
                    "启用" if props.get("drs_enabled") else "未启用",
                ]
            )
        add_table(doc, ["集群", "主机数", "CPU 平均使用率", "内存容量差异", "HA", "DRS"], rows, widths=[3.0, 2.0, 3.0, 3.0, 2.0, 2.0])

    hosts = asset_details(data, "HostSystem")
    if hosts:
        add_heading(doc, "3.2 主机资源使用情况", 2)
        rows = []
        for item in hosts:
            props = item.get("properties") or {}
            rows.append(
                [
                    item.get("object_name", ""),
                    cluster_from_location(item.get("asset_location", "")),
                    fmt(props.get("connection_state")),
                    fmt_percent(props.get("cpu_usage_avg")),
                    fmt_percent(props.get("memory_usage_avg")),
                    "运行" if props.get("ssh_running") else "未运行",
                ]
            )
        add_table(doc, ["主机", "所属集群", "连接状态", "CPU 使用率", "内存使用率", "SSH/Shell"], rows, widths=[3.0, 3.0, 2.4, 2.4, 2.4, 2.4])

    stores = asset_details(data, "Datastore")
    if stores:
        add_heading(doc, "3.3 存储容量使用情况", 2)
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
                    fmt_percent(props.get("thin_provisioning_overcommit_ratio")),
                ]
            )
        add_chart(doc, charts["storage"], width=13.5)
        add_table(doc, ["Datastore", "类型", "已用", "剩余", "状态", "Thin 超分"], rows, widths=[3.5, 2.0, 2.0, 2.0, 2.0, 2.5])

    vms = asset_details(data, "VirtualMachine")
    if vms:
        add_heading(doc, "3.4 虚拟机资源配置分布", 2)
        rows = vm_distribution_rows(vms)
        add_table(doc, ["分布项", "统计"], rows, widths=[5.0, 9.0])

    vcenters = asset_details(data, "vCenter")
    if vcenters or hosts:
        add_heading(doc, "3.5 版本与授权状态", 2)
        rows = version_license_rows(data)
        add_table(doc, ["对象", "版本/状态", "说明"], rows, widths=[4.0, 4.5, 7.0])

    if has_vsan(data):
        rows = vsan_rows(data)
        if rows:
            add_heading(doc, "3.6 vSAN 状态", 2)
            add_table(doc, ["对象", "当前状态", "说明"], rows, widths=[4.0, 4.0, 8.0])


def cluster_from_location(location: str) -> str:
    parts = [part.strip() for part in str(location).split("/") if part.strip()]
    return parts[-1] if parts else "未识别"


def vm_distribution_rows(vms: list[dict[str, Any]]) -> list[list[str]]:
    power = Counter(fmt((item.get("properties") or {}).get("power_state")) for item in vms)
    tools = Counter(fmt((item.get("properties") or {}).get("tools_install_status")) for item in vms)
    hardware = Counter(fmt((item.get("properties") or {}).get("hardware_version")) for item in vms)
    vcpu_buckets: Counter[str] = Counter()
    for item in vms:
        count = (item.get("properties") or {}).get("vcpu_count")
        try:
            number = int(count)
        except (TypeError, ValueError):
            vcpu_buckets["未采集"] += 1
            continue
        if number <= 2:
            vcpu_buckets["1-2 vCPU"] += 1
        elif number <= 4:
            vcpu_buckets["3-4 vCPU"] += 1
        elif number <= 8:
            vcpu_buckets["5-8 vCPU"] += 1
        else:
            vcpu_buckets["> 8 vCPU"] += 1
    return [
        ["电源状态", counter_text(power)],
        ["vCPU 配置", counter_text(vcpu_buckets)],
        ["VMware Tools 状态", counter_text(tools)],
        ["虚拟硬件版本", counter_text(hardware)],
    ]


def counter_text(counter: Counter[str]) -> str:
    return "；".join(f"{key}：{value}" for key, value in counter.items()) if counter else "未采集"


def version_license_rows(data: dict[str, Any]) -> list[list[str]]:
    rows = []
    for item in asset_details(data, "vCenter"):
        props = item.get("properties") or {}
        rows.append(
            [
                item.get("object_name", "vCenter"),
                f"vCenter {fmt(props.get('version'))} / Build {fmt(props.get('build'))}",
                f"证书剩余 {fmt(props.get('certificate_days_remaining'))} 天；授权状态 {license_days_label(props.get('license_days_remaining'))}",
            ]
        )
    for item in asset_details(data, "HostSystem"):
        props = item.get("properties") or {}
        rows.append(
            [
                item.get("object_name", ""),
                fmt(props.get("host_license_name"), "未采集授权名称"),
                f"授权状态：{license_days_label(props.get('host_license_expiration_days'))}；证书剩余 {fmt(props.get('host_certificate_days_remaining'))} 天",
            ]
        )
    return rows


def license_days_label(value: Any) -> str:
    if value is None:
        return "未采集"
    try:
        days = int(value)
    except (TypeError, ValueError):
        return fmt(value)
    if days >= 999999:
        return "永久授权"
    return f"剩余 {days} 天"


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


def risk_stats_section(doc: Document, data: dict[str, Any], charts: dict[str, Path]) -> None:
    findings = data.get("findings") or []
    risk = data.get("risk_summary", {}) or {}
    add_heading(doc, "4. 风险统计", 1)
    add_heading(doc, "4.1 按风险等级统计", 2)
    add_chart(doc, charts["risk"], width=12.5)
    add_table(doc, ["风险等级", "数量"], [[key, int(risk.get(key, 0))] for key in ["P1", "P2", "P3", "P4"]], widths=[4.0, 4.0])

    add_heading(doc, "4.2 按对象类型统计", 2)
    object_counts = Counter(TYPE_LABELS.get(item.get("object_type"), item.get("object_type", "其他")) for item in findings)
    add_chart(doc, charts["objects"], width=12.5)
    add_table(doc, ["对象类型", "风险数量"], [[key, value] for key, value in object_counts.items()], widths=[5.0, 4.0])

    add_heading(doc, "4.3 按风险类别统计", 2)
    category_counts = Counter(classify_finding(item, data.get("customer_info", {}).get("vcenter", "")) for item in findings)
    add_table(doc, ["风险类别", "数量"], [[key, value] for key, value in category_counts.items()], widths=[5.0, 4.0])


def risk_detail_section(doc: Document, data: dict[str, Any]) -> None:
    findings = data.get("findings") or []
    if not findings:
        return
    grouped = aggregate_findings(findings, data.get("customer_info", {}).get("vcenter", ""))
    ordered_categories = ["vCenter 类", "主机类", "存储类", "虚拟机类", "网络类", "vSAN 类"]
    add_heading(doc, "5. 风险详情", 1)
    index = 1
    for category in ordered_categories:
        items = grouped.get(category, [])
        if not items:
            continue
        add_heading(doc, f"5.{index} {category}", 2)
        rows = []
        for item in sorted(items, key=lambda row: (RISK_ORDER.get(row["level"], 99), row["title"])):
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


def aggregate_findings(findings: list[dict[str, Any]], vcenter_name: str) -> dict[str, list[dict[str, Any]]]:
    groups: dict[tuple[str, str, str, str, str], dict[str, Any]] = {}
    for finding in findings:
        level = clean_text(finding.get("risk_level") or "P4")
        category = classify_finding(finding, vcenter_name)
        title = clean_text(finding.get("title") or finding.get("rule_name") or "风险项")
        impact = clean_text(finding.get("business_impact") or finding.get("consequence") or "可能影响日常运维稳定性。")
        suggestion = clean_text(finding.get("recommended_action_zh") or finding.get("remediation") or "建议结合实际环境评估处理。")
        key = (category, level, title, impact, suggestion)
        bucket = groups.setdefault(key, {"category": category, "level": level, "title": title, "impact": impact, "suggestion": suggestion, "objects": []})
        object_name = clean_text(finding.get("object_name"))
        if object_name and object_name not in bucket["objects"]:
            bucket["objects"].append(object_name)
    result: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in groups.values():
        result[item["category"]].append(item)
    return result


def priority_suggestions(data: dict[str, Any]) -> list[str]:
    findings = data.get("findings") or []
    categories = Counter(classify_finding(item, data.get("customer_info", {}).get("vcenter", "")) for item in findings)
    suggestions = []
    if categories.get("主机类") or categories.get("网络类"):
        suggestions.append("建议优先关注主机安全配置和网络链路状态。")
    if categories.get("虚拟机类"):
        suggestions.append("建议结合变更窗口评估虚拟机快照、工具状态和资源配置。")
    if categories.get("存储类"):
        suggestions.append("建议持续关注存储容量使用趋势和路径状态。")
    if has_vsan(data):
        suggestions.append("建议结合 vSAN 集群运行情况持续观察容量与主机状态。")
    suggestions.append("建议定期复核证书与授权状态。")
    return suggestions[:5]


def follow_up_section(doc: Document, data: dict[str, Any]) -> None:
    findings = data.get("findings") or []
    add_heading(doc, "6. 后续处理建议", 1)
    p1_p2 = [item for item in findings if item.get("risk_level") in {"P1", "P2"}]
    p3 = [item for item in findings if item.get("risk_level") == "P3"]
    p4 = [item for item in findings if item.get("risk_level") == "P4"]

    if p1_p2:
        add_heading(doc, "6.1 建议优先处理", 2)
        add_bullets(doc, dedupe_suggestions(p1_p2, limit=5))
    if p3:
        add_heading(doc, "6.2 建议计划处理", 2)
        add_bullets(doc, dedupe_suggestions(p3, limit=5))
    if p4:
        add_heading(doc, "6.3 建议持续关注", 2)
        add_bullets(doc, dedupe_suggestions(p4, limit=5) + ["建议定期复核证书与授权状态，保持后续巡检结果可追踪。"])


def dedupe_suggestions(findings: list[dict[str, Any]], limit: int) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in findings:
        suggestion = clean_text(item.get("recommended_action_zh") or item.get("remediation") or "建议结合实际环境评估处理。")
        if suggestion and suggestion not in seen:
            seen.add(suggestion)
            if not suggestion.startswith("建议"):
                suggestion = "建议" + suggestion
            result.append(suggestion)
        if len(result) >= limit:
            break
    return result or ["建议结合后续运维计划持续观察环境变化。"]


def appendix_section(doc: Document, data: dict[str, Any]) -> None:
    appendix = data.get("appendix") or {}
    evidence = appendix.get("certificate_license_evidence") or []
    assets = data.get("asset_inventory", {}).get("details", {}) or {}
    add_heading(doc, "7. 附录", 1)
    if evidence:
        add_heading(doc, "7.1 证书与授权状态", 2)
        rows = []
        for item in evidence:
            rows.append(
                [
                    clean_text(item.get("object_type_label") or TYPE_LABELS.get(item.get("object_type"), item.get("object_type", ""))),
                    clean_text(item.get("object_name")),
                    clean_text(item.get("result_status_label")),
                    clean_text(item.get("current_value_zh")),
                    clean_text(item.get("expected_value_zh")),
                    parse_time(item.get("collected_at")),
                ]
            )
        add_table(doc, ["对象类型", "对象名称", "核验状态", "当前值", "建议值", "采集时间"], rows, widths=[2.4, 3.0, 2.0, 3.0, 3.0, 3.0])

    asset_rows = []
    for key in ["vCenter", "ClusterComputeResource", "HostSystem", "Datastore", "VirtualMachine"]:
        for item in assets.get(key, []) or []:
            asset_rows.append(
                [
                    TYPE_LABELS.get(key, key),
                    clean_text(item.get("object_name")),
                    clean_text(item.get("asset_location") or item.get("object_path")),
                ]
            )
    if asset_rows:
        add_heading(doc, "7.2 资产清单", 2)
        add_table(doc, ["资产类型", "名称", "位置"], asset_rows, widths=[3.0, 4.0, 9.0])


def verify_docx(path: Path) -> None:
    doc = Document(path)
    parts = [paragraph.text for paragraph in doc.paragraphs if paragraph.text.strip()]
    for table in doc.tables:
        for row in table.rows:
            parts.extend(cell.text for cell in row.cells if cell.text.strip())
    text = "\n".join(parts)
    found = [term for term in BANNED_TERMS if term in text]
    if found:
        raise RuntimeError("banned terms found in prototype: " + ", ".join(found))


def build() -> tuple[Path, Path]:
    data = load_data()
    OUTPUT_DOCX.parent.mkdir(parents=True, exist_ok=True)
    charts = build_charts(data)

    doc = Document()
    set_document_style(doc)
    cover(doc, data)
    section_1(doc, data, charts)
    scope_section(doc, data)
    current_state_section(doc, data, charts)
    risk_stats_section(doc, data, charts)
    risk_detail_section(doc, data)
    follow_up_section(doc, data)
    appendix_section(doc, data)

    doc.save(OUTPUT_DOCX)
    verify_docx(OUTPUT_DOCX)
    shutil.copy2(OUTPUT_DOCX, DESKTOP_DOCX)
    return OUTPUT_DOCX, DESKTOP_DOCX


if __name__ == "__main__":
    output, desktop = build()
    print(f"prototype={output}")
    print(f"desktop={desktop}")
