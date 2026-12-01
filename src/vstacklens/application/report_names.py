"""Freeze customer-facing names at task creation; stable archive ownership is independent."""
from __future__ import annotations

from datetime import datetime
import json
import re
from pathlib import Path


MAX_REPORT_NAME = 115  # Leave room for the longest customer file extension, .docx.


def safe_name(value):
    return re.sub(r'[\\/:*?"<>|\x00-\x1f]', '-', str(value or '')).strip().rstrip('. ')


def is_report_name(value):
    return bool(re.search(r'虚拟化巡检(?:报告)?-.+-\d{8}-\d{4}(?:-\d+)?$', str(value)))


def report_filename(title, extension, *, legacy='index.html'):
    """Only new canonical identities opt into named files; old exports stay readable."""
    return safe_name(title) + extension if is_report_name(title) else legacy


def html_entry(folder):
    """Locate the package entry without renaming any historical artifact."""
    folder = Path(folder)
    named = folder / (folder.name + '.html')
    return named if named.is_file() else folder / 'index.html'


def environment_display_name(name, address):
    label = str(name or "").strip()
    target = str(address or "").strip()
    if not target or label.casefold() == target.casefold():
        return target or label
    return f"{label}（{target}）" if label else target


def archive_address(host, port=443):
    host = str(host or "")
    if port in (None, 443):
        return host
    value = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{value}:{port}"


def report_environment(name, address, *, host=None):
    """Report titles use the short archive alias; UI scope labels keep the address."""
    label = str(name or "").strip()
    target = str(address or "").strip()
    return target if not label or label.casefold() in {target.casefold(), str(host or "").casefold()} else label


def report_name(customer, environment, *, kind="standard", products=(), now=None, existing=(), day=None, sequence=1):
    stamp = now or (datetime.combine(day, datetime.min.time()) if day else datetime.now().astimezone())
    if stamp.tzinfo is not None:
        stamp = stamp.astimezone()
    customer = str(customer or "").strip()
    if customer in {"未指定客户", "默认客户", "Default Customer"}:
        customer = ""
    if kind == "standard":
        selected = {str(value).casefold() for value in products}
        included = [product for product in ("NSX", "AVI") if product.casefold() in selected]
        suffix = f"（含{'、'.join(included)}）" if included else ""
    elif kind in {"deep", "upgrade", "bestpractice"}:
        suffix = {"deep": "（深度）", "upgrade": "（兼容性）", "bestpractice": "（最佳实践）"}[kind]
    else:
        raise ValueError("不支持的报告类型")
    customer, environment = safe_name(customer), safe_name(environment)
    prefix, tail = (f"{customer}虚拟化巡检-" if customer else "虚拟化巡检报告-"), f"{suffix}-{stamp:%Y%m%d-%H%M}"
    # The environment is the only variable-width part. Preserve type and start time.
    if len(prefix + tail) >= MAX_REPORT_NAME:
        raise ValueError("客户名称过长，请缩短客户名称后生成报告")
    used = set(existing)
    number = max(1, sequence)
    while True:
        collision = '' if number == 1 else f'-{number}'
        room = MAX_REPORT_NAME - len(prefix + tail + collision)
        candidate = prefix + environment[:room] + tail + collision
        if candidate not in used:
            return candidate
        number += 1


def preview_title(customer, environment, report_names=(), *, now=None, products=()):
    return report_name(customer, environment, now=now, existing=report_names, products=products)


def read_identity(raw):
    try:
        summary = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return None
    identity = summary.get("report_identity") if isinstance(summary, dict) else None
    keys = ("customer_name", "environment_display_name", "report_name")
    if isinstance(identity, dict) and all(isinstance(identity.get(key), str) for key in keys):
        return identity
    return None


def _existing_titles(conn, base):
    titles = {row[0] for row in conn.execute(
        "SELECT DISTINCT report_name FROM reports WHERE instr(report_name,?)=1", (base,)
    )}
    rows = conn.execute(
        "SELECT json_extract(CASE WHEN json_valid(asset_summary_json) THEN asset_summary_json ELSE '{}' END,"
        "'$.report_identity.report_name') AS title FROM inspection_runs WHERE instr(title,?)=1",
        (base,),
    )
    titles.update(row[0] for row in rows)
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name='integrated_runs'").fetchone():
        titles.update(row[0] for row in conn.execute(
            "SELECT title FROM integrated_runs WHERE instr(title,?)=1", (base,)
        ))
    return titles


def output_names(root):
    """Also reserve orphaned output names without moving or deleting old files."""
    if root is None or not Path(root).exists():
        return set()
    try:
        return {entry.name if entry.is_dir() else entry.stem for entry in Path(root).iterdir()}
    except OSError as error:
        raise ValueError('无法核对报告输出目录中的已有名称，未分配新报告名称。') from error


def next_environment_title(conn, environment_id, customer, environment, *, now=None, products=(), existing=()):
    stamp = now or datetime.now().astimezone()
    archive = conn.execute(
        "SELECT name,host,port FROM vcenters WHERE vcenter_id=?", (environment_id,)
    ).fetchone()
    if archive:
        address = archive_address(archive[1], archive[2])
        environment = report_environment(archive[0], address, host=archive[1])
    products = tuple(products)
    base = report_name(customer, environment, now=stamp, products=products)
    return report_name(customer, environment, now=stamp, products=products, existing=_existing_titles(conn, base) | set(existing))


def next_document_title(conn, customer, environment, stamp):
    """Keep the pre-05 printed title and its collision namespace independent of the UI label."""
    customer = str(customer or "").strip()
    if customer in {"未指定客户", "默认客户", "Default Customer"}:
        customer = ""
    local = stamp.astimezone() if stamp.tzinfo is not None else stamp
    base = "-".join(part for part in (customer, environment, "虚拟化巡检报告", local.strftime("%Y%m%d-%H%M")) if part)
    existing = _existing_titles(conn, base)
    legacy = conn.execute(
        "SELECT json_extract(CASE WHEN json_valid(asset_summary_json) THEN asset_summary_json ELSE '{}' END,"
        "'$.report_identity.document_title') AS doc FROM inspection_runs WHERE instr(doc,?)=1", (base,)
    )
    existing.update(row[0] for row in legacy)
    if conn.execute("SELECT 1 FROM sqlite_master WHERE name='integrated_target_runs'").fetchone():
        parents = conn.execute(
            "SELECT json_extract(CASE WHEN json_valid(target_json) THEN target_json ELSE '{}' END,"
            "'$.document_title') AS doc FROM integrated_target_runs "
            "WHERE ordinal=0 AND instr(doc,?)=1", (base,)
        )
        existing.update(row[0] for row in parents)
    number = 1
    title = base
    while title in existing:
        number += 1
        title = f"{base}-{number}"
    return title


def frozen_document_title(identity):
    return identity.get("document_title") or identity["report_name"]


def freeze_identity(conn, run_id, customer, explicit_title=None, *, document_title=None, report_root=None):
    row = conn.execute(
        "SELECT r.asset_summary_json,r.created_at,v.vcenter_id,v.name,v.host,v.port,c.customer_name "
        "FROM inspection_runs r JOIN vcenters v ON v.vcenter_id=r.vcenter_id "
        "LEFT JOIN customers c ON c.customer_id=r.customer_id WHERE r.run_id=?",
        (run_id,),
    ).fetchone()
    if row is None:
        raise ValueError("无法确认报告环境")
    frozen = read_identity(row[0])
    if frozen is not None:
        return frozen["report_name"]
    summary = json.loads(row[0] or "{}")
    display = environment_display_name(row[3], archive_address(row[4], row[5]))
    # Older service callers pass only the stable environment ID. The desktop
    # always supplies its report field, including a deliberately empty string.
    if customer is None:
        archived = row[6]
        customer = "" if archived in {"未指定客户", "默认客户", "Default Customer"} else archived
    customer = str(customer or "").strip()
    stamp = datetime.fromisoformat(row[1].replace("Z", "+00:00"))
    # Integrated children inherit the public name already reserved together with the document title.
    title = explicit_title if document_title else None
    title = title or next_environment_title(conn, row[2], customer, display, now=stamp, existing=output_names(report_root))
    summary["report_identity"] = {
        "version": 2,
        "customer_name": customer,
        "environment_display_name": display,
        "report_name": title,
        "document_title": title,
    }
    conn.execute(
        "UPDATE inspection_runs SET asset_summary_json=? WHERE run_id=?",
        (json.dumps(summary, ensure_ascii=False), run_id),
    )
    return title
