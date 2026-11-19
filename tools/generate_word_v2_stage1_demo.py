from __future__ import annotations

import argparse
import json
from pathlib import Path

from vstacklens.reports.report_model import ReportDataFactory
from vstacklens.reports.word_v2_renderer import WordV2Renderer
from vstacklens.reports.word_v2_view_model import STAGE1_CATEGORY_IDS, WordV2ViewModelBuilder


def load_report(payload_path: Path):
    payload = json.loads(payload_path.read_text(encoding="utf-8"))
    context = dict(payload.get("report_context") or {})
    info = context.get("report_info") or {}
    customer = context.get("customer_info") or {}
    environment = context.get("environment_info") or {}
    assets = payload.get("assets") or {}
    context["run"] = {"run_id": info.get("run_id", "word-v2-stage1-demo"), "updated_at": info.get("generated_at", "")}
    context["scope"] = {
        "customer_name": customer.get("customer_name"),
        "site_name": customer.get("site_name") or customer.get("customer_name") or "未指定站点",
        "vcenter_host": environment.get("vcenter") or "",
    }
    context["findings"] = payload.get("findings") or []
    context["asset_summary"] = assets.get("summary") or {}
    context["asset_details"] = assets.get("details") or {}
    context["asset_total"] = assets.get("total", 0)
    return ReportDataFactory().from_context(context)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the stage-one Word V2 demo.")
    parser.add_argument("payload", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    report = load_report(args.payload)
    report.report_info.report_version = "V2-Stage1-Demo"
    model = WordV2ViewModelBuilder(category_ids=STAGE1_CATEGORY_IDS).build(report)
    WordV2Renderer().render(model, args.output)
    print(args.output.resolve())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
