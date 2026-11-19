"""Frozen, customer-facing comparison export using the history page's projection.

The command-line entry point and desktop worker share this function. Importing
the existing history projection helpers does not create a Qt application/window.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from html import escape
from pathlib import Path
from string import Template
import sqlite3


_NAMES = {"HostSystem": "ESXi 主机", "VirtualMachine": "虚拟机", "Datastore": "数据存储",
          "ClusterComputeResource": "集群", "vCenter": "vCenter"}
_CHANGES = (("new", "新增"), ("resolved", "已解决"), ("worse", "变差"),
            ("better", "改善"), ("unchanged", "未变化"))


def _time(value):
    if not value:
        return "未取得"
    try:
        moment = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return "无法确认"


def _table(headers, rows, *, empty="无此类变化"):
    head = "".join(f"<th>{escape(str(value))}</th>" for value in headers)
    body = "".join("<tr>" + "".join(f"<td>{escape('未取得' if value is None else str(value))}</td>" for value in row) + "</tr>"
                   for row in rows)
    if not body:
        body = f'<tr><td colspan="{len(headers)}">{escape(empty)}</td></tr>'
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def build_comparison_view(conn, baseline, current, *, environment_id, group=None):
    """Use exactly the category and inventory semantics used by the history page."""
    from vstacklens.application.caliber_reader import load_connection
    from vstacklens.application.home_view import category_changes, date_value
    from vstacklens.desktop.november_history import _selected_pair, _inventory, _fill_asset_changes

    path = Path(conn.execute("PRAGMA database_list").fetchone()[2]).resolve()
    pair = _selected_pair(conn, path, environment_id, group, baseline, current)
    if pair is None:
        raise ValueError("所选两次巡检不属于同一有效环境")
    previous_caliber, current_caliber = load_connection(conn, baseline), load_connection(conn, current)
    if any(value.get("state") != "complete" for value in (previous_caliber, current_caliber)):
        raise ValueError("所选历史巡检缺少完整的可比资料")
    category = category_changes(current_caliber, previous_caliber)
    before, after = _inventory(conn, baseline), _inventory(conn, current)
    assets = {"asset_rows": [], "asset_numbers": {}}
    _fill_asset_changes(assets, before, after, date_value(pair[baseline]["stamp"]))
    metadata = {}
    for run_id in (baseline, current):
        row = conn.execute(
            "SELECT r.run_id,c.customer_name,v.name,v.host,"
            "COALESCE(r.finished_at,r.updated_at,r.created_at) AS stamp "
            "FROM inspection_runs r JOIN customers c ON c.customer_id=r.customer_id "
            "JOIN vcenters v ON v.vcenter_id=r.vcenter_id WHERE r.run_id=?", (run_id,),
        ).fetchone()
        if row is None:
            raise ValueError("所选巡检缺少客户或环境归属资料")
        record = dict(row)
        record["name"] = record["name"] or record["host"] or "环境名称未取得"
        record["host"] = record["host"] or "管理地址未取得"
        record["customer_name"] = record["customer_name"] or "客户名称未取得"
        metadata[run_id] = record
    changes = []
    for kind in ("HostSystem", "VirtualMachine", "Datastore"):
        changes.append({"kind": kind, "name": _NAMES[kind],
                        "before": sum(key[0] == kind for key in before),
                        "after": sum(key[0] == kind for key in after),
                        "added": sum(row["kind"] == kind and row["change"] == "新增" for row in assets["asset_rows"]),
                        "removed": sum(row["kind"] == kind and row["change"] == "移除" for row in assets["asset_rows"])})
    name = group.display_name if group else metadata[current]["name"]
    return {"title": f"{name} · 虚拟化巡检对比报告", "scope": "vCenter / vSAN",
            "customer_name": metadata[current]["customer_name"], "environment_name": name,
            "environment_id": pair[current]["vcenter_id"], "baseline_run_id": baseline,
            "current_run_id": current, "previous": metadata[baseline], "current": metadata[current],
            "category": category, "asset_summary": changes, **assets}


def render_comparison_html(view, output_dir):
    """Render a standalone offline document; scan before publication."""
    from vstacklens.application.artifact_publish import staged_report
    from vstacklens.application.artifact_safety import ensure_artifacts_safe

    template = Template((Path(__file__).parent / "templates" / "comparison-report.html").read_text(encoding="utf-8"))
    snapshots = []
    for label, record in (("上次巡检", view["previous"]), ("本次巡检", view["current"])):
        snapshots.append((label, _time(record["stamp"]), view["scope"], record["name"], record["host"]))
    totals = "".join(f'<div class="count"><strong>{view["category"][key]} 类</strong><span>{name}</span></div>'
                     for key, name in _CHANGES)
    sections = []
    for key, name in _CHANGES:
        rows = [row for row in view["category"]["rows"] if row["change"] == key]
        sections.append(f'<section id="{key}"><h3>{name} · {len(rows)} 类</h3>' + _table(
            ("等级", "问题", "本次涉及对象", "与上次相比"),
            [(row.get("priority") or "未确认", row["title"],
              "资料不足" if row.get("count") is None else f'{row["count"]} 个', row["change_text"])
             for row in rows]) + "</section>")
    summary = []
    for row in view["asset_summary"]:
        unit = "台" if row["kind"] in {"HostSystem", "VirtualMachine"} else "个"
        summary.append((row["name"], *(f'{row[key]} {unit}' for key in ("before", "after", "added", "removed"))))
    asset_rows = [(row["change"], _NAMES.get(row["kind"], "其他资产"), row["name"], row["detail"])
                  for row in view["asset_rows"]]
    page = template.substitute(title=escape(view["title"]), customer=escape(view["customer_name"]),
                               snapshots=_table(("记录", "巡检时间（北京时间）", "范围", "环境", "管理地址"), snapshots),
                               totals=totals, categories="".join(sections),
                               asset_summary=_table(("资产类型", "上次", "本次", "新增", "移除"), summary),
                               assets=_table(("变化", "资产类型", "对象", "详情"), asset_rows))
    with staged_report(Path(output_dir)) as (stage, target):
        html = stage / "comparison.html"
        html.write_text(page, encoding="utf-8")
        ensure_artifacts_safe([html])
    return target / "comparison.html"


def export_comparison_report(db, environment_id, baseline, current, output_dir, *, group_key=None):
    """Read saved results only; return the same result contract as the UI worker."""
    from vstacklens.application.desktop_deliveries import write_delivery
    from vstacklens.application.environment_groups import read_environment_groups, select_environment_group
    from vstacklens.reports.run_compare import RunComparisonBuilder
    from vstacklens.application.artifact_safety import ensure_artifacts_safe

    db = Path(db).resolve()
    group = None
    if group_key:
        group = select_environment_group(read_environment_groups(db), group_key=group_key)
        if group is None:
            raise ValueError("所选环境范围已变化")
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("BEGIN")
        view = build_comparison_view(conn, baseline, current, environment_id=environment_id, group=group)
        html = render_comparison_html(view, output_dir)
        detail_dir = html.parent.with_name(html.parent.name + "_comparison")
        detail = RunComparisonBuilder().write_json(conn, baseline, current, detail_dir)
        ensure_artifacts_safe([detail])
    write_delivery(html.parent, {
        "kind": "comparison", "environment_id": view["environment_id"],
        "standard_run_id": current, "baseline_run_id": baseline, "status": "完成",
        "title": view["title"], "customer_name": view["customer_name"],
        "environment_name": view["environment_name"], "formats": {"HTML": str(html)},
    })
    return {"html": html, "json": detail, "folder": html.parent, "environment_id": view["environment_id"],
            "baseline_run_id": baseline, "comparison_run_id": current}
