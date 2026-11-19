from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

from docx import Document
from docx.enum.table import WD_CELL_VERTICAL_ALIGNMENT, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor

from word_report_v2_final_prototype import final_cover, risk_order, risk_sentence
from word_report_v2_final_r2_prototype import (
    BANNED_TERMS,
    DELETED_HEADINGS,
    REQUIRED_HEADINGS,
    aggregate_risks,
    detail_table,
    load_data,
    summary_rows,
)
from word_report_v2_prototype import (
    ROOT,
    add_heading,
    add_paragraph,
    add_table,
    asset_summary,
    clean_text,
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


OUTPUT_DOCX = ROOT / "out" / "word-report-v2-prototype-final-r3.docx"
DESKTOP_DOCX = Path.home() / "Desktop" / "VStackLens-Word-V2-Prototype-Final-R3.docx"
MAX_SUMMARY_ROWS = 20
MAX_DETAIL_ROWS = 10

LEVEL_STYLE = {
    "P1": {"fill": "C00000", "font": RGBColor(255, 255, 255)},
    "P2": {"fill": "7030A0", "font": RGBColor(255, 255, 255)},
    "P3": {"fill": "FFC000", "font": RGBColor(0, 0, 0)},
    "P4": {"fill": "70AD47", "font": RGBColor(0, 0, 0)},
}

SUMMARY_WIDTHS_INCH = [0.50, 0.75, 1.10, 4.30]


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
    add_level_definition_table(
        doc,
        [
            ["P1", "建议优先关注，通常涉及可用性、安全、容量或关键配置风险"],
            ["P2", "建议纳入近期优化计划"],
            ["P3", "建议结合日常运维持续优化"],
            ["P4", "建议持续观察或作为配置规范参考"],
        ],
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


def add_issue_summary_table(doc: Document, rows: list[list[str]]) -> None:
    if not rows:
        return
    headers = ["序号", "等级", "分类", "问题描述"]
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    repeat_header(table.rows[0])

    for idx, header in enumerate(headers):
        set_summary_cell(table.rows[0].cells[idx], header, bold=True, align_center=True)
        shade_cell(table.rows[0].cells[idx], "D9EAF7")
        set_cell_width(table.rows[0].cells[idx], SUMMARY_WIDTHS_INCH[idx])

    for row in rows:
        cells = table.add_row().cells
        for idx, value in enumerate(row):
            align_center = idx in {0, 1, 2}
            set_summary_cell(cells[idx], value, align_center=align_center)
            set_cell_width(cells[idx], SUMMARY_WIDTHS_INCH[idx])
        level = row[1]
        style = LEVEL_STYLE.get(level, LEVEL_STYLE["P4"])
        shade_cell(cells[1], style["fill"])
        color_cell_text(cells[1], style["font"], bold=True)
    doc.add_paragraph()


def add_level_definition_table(doc: Document, rows: list[list[str]]) -> None:
    headers = ["等级", "说明"]
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    for idx, header in enumerate(headers):
        set_summary_cell(table.rows[0].cells[idx], header, bold=True, align_center=(idx == 0))
        shade_cell(table.rows[0].cells[idx], "D9EAF7")
        set_cell_width(table.rows[0].cells[idx], [0.75, 5.85][idx])
    for level, description in rows:
        cells = table.add_row().cells
        set_summary_cell(cells[0], level, align_center=True)
        set_summary_cell(cells[1], description)
        set_cell_width(cells[0], 0.75)
        set_cell_width(cells[1], 5.85)
        style = LEVEL_STYLE.get(level, LEVEL_STYLE["P4"])
        shade_cell(cells[0], style["fill"])
        color_cell_text(cells[0], style["font"], bold=True)
    doc.add_paragraph()


def set_summary_cell(cell: Any, text: Any, bold: bool = False, align_center: bool = False) -> None:
    cell.text = ""
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER
    paragraph = cell.paragraphs[0]
    paragraph.alignment = WD_ALIGN_PARAGRAPH.CENTER if align_center else WD_ALIGN_PARAGRAPH.LEFT
    run = paragraph.add_run(clean_text(text))
    run.bold = bold
    run.font.name = "Microsoft YaHei"
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Microsoft YaHei")
    run.font.size = Pt(9)


def color_cell_text(cell: Any, color: RGBColor, bold: bool = False) -> None:
    for paragraph in cell.paragraphs:
        for run in paragraph.runs:
            run.font.color.rgb = color
            run.bold = bold


def set_cell_width(cell: Any, width_inch: float) -> None:
    cell.width = Inches(width_inch)
    tc_pr = cell._tc.get_or_add_tcPr()
    tc_w = tc_pr.first_child_found_in("w:tcW")
    if tc_w is None:
        tc_w = OxmlElement("w:tcW")
        tc_pr.append(tc_w)
    tc_w.set(qn("w:w"), str(int(width_inch * 1440)))
    tc_w.set(qn("w:type"), "dxa")


def repeat_header(row: Any) -> None:
    tr_pr = row._tr.get_or_add_trPr()
    header = OxmlElement("w:tblHeader")
    header.set(qn("w:val"), "true")
    tr_pr.append(header)


def risk_detail_section(doc: Document, data: dict[str, Any]) -> None:
    aggregated = aggregate_risks(data.get("findings") or [])
    if not aggregated:
        return
    ordered_categories = ["vCenter 类", "主机类", "存储类", "虚拟机类", "网络类", "vSAN 类"]
    by_category: dict[str, list[dict[str, Any]]] = {}
    for item in aggregated:
        by_category.setdefault(item["category"], []).append(item)

    add_heading(doc, "3. 风险详情", 1)
    visible_category_index = 1
    for category in ordered_categories:
        items = by_category.get(category, [])
        if not items:
            continue
        number = f"3.{visible_category_index}"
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
        visible_category_index += 1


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
    if banned_found:
        raise RuntimeError("banned terms found in R3 prototype: " + ", ".join(banned_found))
    if missing:
        raise RuntimeError("required headings missing: " + ", ".join(missing))
    if deleted or any(heading.startswith("1.5") for heading in headings):
        raise RuntimeError("deleted headings still present")
    if not has_issue_summary_table(doc):
        raise RuntimeError("missing issue summary table in section 1.4")
    fills = summary_level_fills(doc)
    if any(fill != LEVEL_STYLE[level]["fill"] for level, fill in fills.items()):
        raise RuntimeError("summary level colors do not match R3 palette")
    if not risk_category_numbers_are_continuous(headings):
        raise RuntimeError("risk category headings are not continuous")
    return {"headings": headings, "tables": len(doc.tables), "inline_shapes": len(doc.inline_shapes)}


def has_issue_summary_table(doc: Document) -> bool:
    expected = ["序号", "等级", "分类", "问题描述"]
    for table in doc.tables:
        headers = [cell.text.strip() for cell in table.rows[0].cells]
        if headers == expected:
            return True
    return False


def summary_level_fills(doc: Document) -> dict[str, str]:
    result: dict[str, str] = {}
    table = issue_summary_table(doc)
    if table is None:
        return result
    for row in table.rows[1:]:
        level = row.cells[1].text.strip()
        fill = cell_fill(row.cells[1])
        result.setdefault(level, fill)
    return {key: result[key] for key in sorted(result)}


def issue_summary_table(doc: Document) -> Any | None:
    expected = ["序号", "等级", "分类", "问题描述"]
    for table in doc.tables:
        headers = [cell.text.strip() for cell in table.rows[0].cells]
        if headers == expected:
            return table
    return None


def cell_fill(cell: Any) -> str:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = tc_pr.find(qn("w:shd"))
    if shd is None:
        return ""
    return shd.get(qn("w:fill"), "")


def risk_category_numbers_are_continuous(headings: list[str]) -> bool:
    category_numbers = []
    for heading in headings:
        number = heading.split(" ", 1)[0]
        if not number.startswith("3.") or number.count(".") != 1:
            continue
        suffix = number.split(".")[1]
        if not suffix.isdigit():
            continue
        category_numbers.append(int(suffix))
    return category_numbers == list(range(1, len(category_numbers) + 1))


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
