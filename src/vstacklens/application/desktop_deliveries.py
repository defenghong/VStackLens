"""Desktop-only delivery records for existing Deep and comparison exporters.

No standard run is fabricated and no database schema is extended. Readers run
in the desktop refresh worker, and only publish real files below the output root.
"""
from pathlib import Path
from datetime import datetime, timezone
import json
import sqlite3


def write_delivery(folder, record):
    path=Path(folder)/'desktop-task.json'
    record={'created_at':datetime.now(timezone.utc).isoformat(),**record}
    with path.open('x',encoding='utf-8') as stream:
        json.dump(record,stream,ensure_ascii=False,indent=2)
    return path


def read_deliveries(root, db, environment_id, cancelled=lambda: False, *, environment_group=None):
    """Discover published manifests and check both stable archive and standard task for a group."""
    from contextlib import closing
    from vstacklens.application.inspection_service import ReportCenterItem

    root = Path(root).resolve()
    items, formats, records = [], {}, []
    if not root.is_dir():
        return items, formats, records
    if environment_group is not None and environment_group.db_path != Path(db).resolve():
        raise ValueError("交付记录与所选数据库不一致")
    ignored = set()
    if Path(db).is_file():
        with closing(sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)) as conn:
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name='report_center_ignored_items'").fetchone():
                ignored = {str(row[0]) for row in conn.execute("SELECT path_key FROM report_center_ignored_items")}
    for path in root.rglob("desktop-task.json"):
        if cancelled():
            break
        try:
            if not path.resolve().is_relative_to(root) or path.stat().st_size > 131072:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or data.get("kind") not in {"deep", "comparison"}:
                continue
            owner = data.get("environment_id")
            if not owner:
                continue
            if environment_group is None:
                if environment_id and owner != environment_id:
                    continue
            else:
                if owner not in environment_group.member_ids:
                    continue
                if not environment_group.contains(data.get("standard_run_id")):
                    continue
                if data.get("kind") == "comparison" and not environment_group.contains(data.get("baseline_run_id")):
                    continue
            current = {}
            available = data.get("formats")
            if not isinstance(available, dict):
                continue
            for name, value in available.items():
                if name not in {"HTML", "Word", "PDF"} or not isinstance(value, str):
                    continue
                candidate = Path(value).resolve()
                if candidate.is_relative_to(path.parent.resolve()) and candidate.is_file():
                    current[name] = candidate
            if not current:
                continue
            records.append({**data, "record_path": str(path)})
            if str(path.parent.resolve()).casefold() in ignored:
                continue
            kind = "深度巡检" if data["kind"] == "deep" else "对比报告"
            items.append(ReportCenterItem(
                None, next(iter(current.values())), path.parent, path, data.get("title") or kind,
                data.get("customer_name", ""), data.get("environment_name", ""), data.get("created_at", ""),
                None, {}, {}, [], "", data.get("status", "完成"), kind, str(path.parent),
            ))
            formats[str(path)] = current
        except (OSError, ValueError, TypeError, KeyError):
            continue
    items.sort(key=lambda item: item.assessment_time, reverse=True)
    return items, formats, records
