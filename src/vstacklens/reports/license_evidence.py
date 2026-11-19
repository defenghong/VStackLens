"""Shared license wording; legacy numbers cannot certify permanent entitlement."""
from __future__ import annotations

from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from typing import Any

from vstacklens.collection.license_state import verified_state

LICENSE_RULES = {'VSL-VC-006': 'vCenter', 'VSL-HOST-023': 'HostSystem'}
LICENSE_COLUMNS = ['对象', '授权名称', '版本', '到期日', '状态']


def _datetime(value):
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value
    try:
        return _datetime(datetime.fromisoformat(str(value).strip().replace('Z', '+00:00')))
    except (ValueError, TypeError):
        return None


def license_row(props, *, host=False, object_key=None, name='', collected_at=None,
                result_status='', risk_level='') -> dict:
    """Project saved, entity-bound evidence; never reinterpret a legacy scalar."""
    state = verified_state(props, host, object_key)
    prefix = 'host_license_' if host else 'license_'
    row = {'object_type':'HostSystem' if host else 'vCenter', 'object_key':str(object_key or ''),
           'name':str(name), 'expiry_date':'资料不足', 'days':'资料不足', 'status':'资料不足',
           'risk_level':'', 'license_name': state.get('name') or props.get(prefix + 'name'),
           'license_version': state.get('product_version') or state.get('edition') or props.get(prefix + 'edition'),
           'unassigned': state.get('query_status') == 'success' and state.get('assigned') is False}
    if (state.get('assigned') is not True or state.get('query_status') in
            {'read_failed','query_failed','permission_denied','identity_mismatch','partial','unavailable'}):
        return row
    kind = state.get('expiration_state')
    if kind == 'perpetual' and state.get('perpetual_evidence') and state.get('is_evaluation') is not True:
        return {**row, 'expiry_date':'永久授权', 'days':'不限期', 'status':'正常'}
    expiry = _datetime(state.get('expiration_at')) if kind == 'dated' else None
    captured = _datetime(state.get('acquired_at')) or _datetime(collected_at)
    if expiry is not None:
        row['observed_expiry_date'] = expiry.strftime('%Y-%m-%d')
    if expiry is None or captured is None or result_status not in {'passed','failed'}:
        return row
    days = (expiry-captured).days
    status = '已过期' if days < 0 else '即将过期' if result_status == 'failed' else '正常'
    return {**row, 'expiry_date':expiry.strftime('%Y-%m-%d'), 'days':f'{days} 天',
            'status':status, 'risk_level':risk_level if status != '正常' else ''}


def license_table(details):
    """Present captured names and expiry dates without internal object IDs."""
    rows = []
    for item in details:
        name = item['name']
        if item['object_type'] == 'vCenter' and not name.casefold().startswith('vcenter'):
            name = ('vCenter ' + name).strip()
        expiry = '永久' if item['expiry_date'] == '永久授权' else item.get('observed_expiry_date') or '未取得'
        status = '未分配' if item.get('unassigned') else item['status']
        rows.append([name or '资料不足', item.get('license_name') or '资料不足', item.get('license_version') or '资料不足', expiry, status])
    return {'columns': LICENSE_COLUMNS.copy(), 'rows': rows}


def license_details(records, *, assets=None, collected_at=None):
    """One row per saved license object for desktop and all report formats."""
    assets = assets or {}
    entries = [asdict(v) if is_dataclass(v) else dict(v) for v in records or []]
    rows = {}; represented = set()
    for entry in entries:
        kind = LICENSE_RULES.get(entry.get('rule_id'))
        if not kind:
            continue
        raw = entry.get('raw_evidence') or {}; evidence = entry.get('evidence') or {}
        key = str(entry.get('object_key') or raw.get('object_key') or evidence.get('object_key') or '')
        name = str(entry.get('object_name') or '')
        candidates = [v for v in assets.get(kind) or [] if key and str(v.get('object_key') or '') == key]
        if not key:
            candidates = [v for v in assets.get(kind) or [] if v.get('object_name') == name]
        asset = candidates[0] if len(candidates) == 1 else {}
        key = key or str(asset.get('object_key') or '')
        props = {**(asset.get('properties') or {}), **(raw.get('observed_detail') or {}),
                 **(evidence.get('observed_detail') or {}), **(entry.get('observed_detail') or {})}
        row = license_row(props, host=kind == 'HostSystem', object_key=key or None, name=name,
                          collected_at=entry.get('collected_at') or collected_at,
                          result_status=entry.get('result_status'), risk_level=entry.get('risk_level') or '')
        rows[(kind,key or name)] = row; represented.add((kind,key or name))
    for kind in ('vCenter','HostSystem'):
        for asset in assets.get(kind) or []:
            key = str(asset.get('object_key') or ''); name = str(asset.get('object_name') or '')
            if (kind,key or name) not in represented:
                rows[(kind,key or name)] = license_row(asset.get('properties') or {}, host=kind == 'HostSystem',
                    object_key=key or None, name=name, collected_at=collected_at)
    return sorted(rows.values(), key=lambda row:(row['object_type'] != 'vCenter',row['name'],row['object_key']))


def report_license_details(report, context=None):
    context = context or {}; inputs = getattr(report,'caliber_inputs',{}) or {}
    appendix = getattr(report,'appendix',{}) or {}; timing = appendix.get('run_timing') or context.get('run_timing') or {}
    captures = appendix.get('certificate_license_evidence') or context.get('certificate_license_evidence') or []
    return license_details(inputs.get('object_results') or captures,
        assets=(getattr(report,'asset_inventory',{}) or {}).get('details') or {},
        collected_at=inputs.get('captured_at') or timing.get('started_at') or (context.get('run') or {}).get('started_at'))


def expiry_label(props: dict[str, Any], host: bool = False, object_key: str | None = None) -> str:
    row = license_row(props, host=host, object_key=object_key,
                      result_status='passed')
    if row['expiry_date'] in {'永久授权','资料不足'}:
        return row['expiry_date']
    return f"{row['expiry_date']}；剩余 {row['days']}"


def license_summary(props: dict[str, Any], host: bool = False, object_key: str | None = None) -> str:
    prefix = "host_license_" if host else "license_"
    state = verified_state(props, host, object_key)
    assigned = state.get("assigned") if state else None
    assignment = "已分配" if assigned is True else "未分配" if assigned is False else "分配状态无法确认"
    name = state.get("name") if state else None
    version = (state.get("product_version") or state.get("edition")) if state else None
    parts = [str(v) for v in (name, f"版本 {version}" if version else None, assignment) if v]
    if not state and (props.get(prefix + "name") or props.get(prefix + "edition")):
        parts.append("未绑定参考记录：" + " / ".join(str(v) for v in (props.get(prefix + "name"), props.get(prefix + "edition")) if v))
    if not name and assigned is not False and state.get("records"):
        labels = [str(r.get("name") or "名称未取得") + (f" / {r['edition']}" if r.get("edition") else "")
                  for r in state["records"]]
        parts.append("实体分配记录：" + "、".join(labels))
    if state.get("is_evaluation") is True:
        parts.append("评估授权")
    parts.append(expiry_label(props, host, object_key))
    # Preserve the captured diagnostic reason in rule evidence summaries.
    # Customer expiry cells continue to come from license_row/license_details.
    if state.get('expiration_state') not in {'perpetual','dated'}:
        reason = state.get('reason') or props.get(prefix + 'probe_status')
        if reason:
            parts.append(str(reason))
    return "；".join(parts)
