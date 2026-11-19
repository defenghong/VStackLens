"""The real PDF cover keeps long titles inside its colored panel."""
from __future__ import annotations

import json
import re
import shutil
import subprocess

import pymupdf
import pytest

from vstacklens.reports.pdf_report import PdfReportEngine
from vstacklens.resources import report_template_dir


@pytest.mark.parametrize("title", [
    "虚拟化巡检报告",
    "实验室复测虚拟化巡检-192.0.2.111-20261112-1110",
    "标准巡检报告-" + "A" * 80 + "-20261112-1110",
    "某大型客户集团的生产虚拟化数据中心" * 3 + "虚拟化巡检报告-" + "核心生产环境" * 5,
])
def test_cover_title_is_complete_and_inside_panel(tmp_path, title):
    data = {
        "title": title, "customer": "报告测试客户", "date": "2026-11-12 11:11",
        "navy": "#163B63", "ink": "#24364A", "neutral": "#607387",
        "colors": {"P1": "#B3261E", "P2": "#A15C07", "P3": "#3F6688"},
        "sections": [],
        "opening": {
            "conclusion": "关注", "priorities": [], "more": "",
            "statistics": "本次共检查 1673 条，通过 1563 条，未通过 110 条。",
        },
        "visual": {
            "header_identity": "虚拟化巡检报告", "date_label": "巡检日期 2026-11-12",
            "footer_identity": "巡检日期 2026-11-12",
            "display_title": title, "cover_label": "",
            "platform": "vCenter 8.0.3 · Build 24853646",
            "opening_kpis": [
                {"label": "问题类别", "value": "18", "detail": "P1 1 · P2 5 · P3 12"},
                {"label": "受影响对象", "value": "75", "detail": ""},
                {"label": "检查统计", "value": "1673", "detail": "通过 1563 · 未通过 110"},
            ],
        },
    }
    templates = report_template_dir()
    for name in ("customer-document.typ", "report-style.typ"):
        shutil.copy2(templates / name, tmp_path / name)
    (tmp_path / "document.json").write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    output = tmp_path / "cover.pdf"
    result = subprocess.run(
        [str(PdfReportEngine()._typst_binary()), "compile", "--root", str(tmp_path),
         str(tmp_path / "customer-document.typ"), str(output)],
        capture_output=True, text=True, encoding="utf-8", timeout=30,
    )
    assert result.returncode == 0, result.stderr
    with pymupdf.open(output) as pdf:
        page = pdf[0]
        panels = [drawing["rect"] for drawing in page.get_drawings()
                  if drawing.get("fill") and all(abs(a - b) < 0.005 for a, b in zip(
                      drawing["fill"], (22 / 255, 59 / 255, 99 / 255), strict=True))]
        panel = max(panels, key=lambda rect: rect.get_area())
        spans = [span for block in page.get_text("dict")["blocks"]
                 for line in block.get("lines", []) for span in line["spans"]]
        rules=[drawing["rect"] for drawing in page.get_drawings()
               if drawing["rect"].width > panel.width*0.7 and drawing["rect"].height < 2
               and panel.y0 < drawing["rect"].y0 < panel.y1]
        separator=min(rect.y0 for rect in rules)
        title_spans = [span for span in spans if span["color"] == 0xFFFFFF and span["bbox"][3] < separator]
        visible_title = re.sub(r"\\s+", "", "".join(span["text"] for span in title_spans))
        assert visible_title == re.sub(r"\\s+", "", title)
        assert title_spans
        for span in title_spans:
            box = pymupdf.Rect(span["bbox"])
            assert box.x0 >= panel.x0 + 27
            assert box.x1 <= panel.x1 - 27
            assert box.y0 >= panel.y0
            assert box.y1 <= panel.y1 - 27
        if title == "虚拟化巡检报告":
            assert all(span["size"] == 28 for span in title_spans)
        assert data["opening"]["statistics"] in page.get_text()
