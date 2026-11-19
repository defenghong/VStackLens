"""One read-only certificate projection for the desktop and every report."""
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, timedelta
import math
import re
from typing import Any

CERTIFICATE_RULES={'VSL-VC-005':'vCenter','VSL-HOST-008':'HostSystem'}


def _date(value):
    if isinstance(value,datetime):return value.date()
    if isinstance(value,date):return value
    text=str(value or '').strip()
    try:return date.fromisoformat(text[:10])
    except ValueError:pass
    try:return datetime.strptime(text,'%b %d %H:%M:%S %Y %Z').date()
    except ValueError:return None


def _days(value):
    if isinstance(value,bool) or value is None:return None
    if isinstance(value,str):
        text=value.strip()
        if not re.fullmatch(r'-?\d+(?:\.\d+)?(?:\s*天)?',text):return None
        value=text.removesuffix('天').strip()
    try:result=float(value)
    except (TypeError,ValueError):return None
    if not math.isfinite(result):return None
    return int(result) if result.is_integer() else result


def _entry_capture(entry):
    evidence=entry.get('evidence') or {};raw=entry.get('raw_evidence') or {}
    return _date(entry.get('collected_at') or evidence.get('collected_at') or raw.get('collected_at'))


def _entry_key(entry):
    return str(entry.get('object_key') or (entry.get('raw_evidence') or {}).get('object_key')
               or (entry.get('evidence') or {}).get('object_key') or '')


def certificate_details(records, *, assets=None, collected_at=None, capture_records=None):
    """Use saved rule outcomes and recorded capture dates, never a regeneration clock."""
    assets=assets or {}
    normalized=[asdict(item) if is_dataclass(item) else dict(item) for item in records or []]
    captures=normalized+[asdict(item) if is_dataclass(item) else dict(item) for item in capture_records or []]
    task_date=_date(collected_at)
    if task_date is None:
        dates={value for entry in captures if (value:=_entry_capture(entry)) is not None}
        if len(dates)==1:task_date=next(iter(dates))
    represented=set();rows=[]
    for entry in normalized:
        kind=CERTIFICATE_RULES.get(entry.get('rule_id'))
        if not kind:continue
        name=str(entry.get('object_name') or '');key=_entry_key(entry)
        candidates=assets.get(kind) or []
        matches=[a for a in candidates if key and str(a.get('object_key') or '')==key]
        if not matches:
            matches=[a for a in candidates if a.get('object_name')==name]
            if len(matches)!=1:matches=[]
        asset=matches[0] if len(matches)==1 else {}
        key=key or str(asset.get('object_key') or entry.get('result_id') or name)
        represented.add((kind,key))
        rows.append(_row(kind,entry,asset,task_date,key,name))
    for kind in ('vCenter','HostSystem'):
        for asset in assets.get(kind) or []:
            key=str(asset.get('object_key') or asset.get('object_name') or '');name=str(asset.get('object_name') or '')
            if (kind,key) in represented:continue
            same_kind=[entry for entry in captures if (CERTIFICATE_RULES.get(entry.get('rule_id')) or entry.get('object_type'))==kind]
            matching=[entry for entry in same_kind if key and _entry_key(entry)==key]
            if not matching and sum(a.get('object_name')==name for a in assets.get(kind) or [])==1:
                matching=[entry for entry in same_kind if not _entry_key(entry) and entry.get('object_name')==name]
            dates={value for entry in matching if (value:=_entry_capture(entry)) is not None}
            metadata={'collected_at':next(iter(dates))} if len(dates)==1 else {}
            candidate=_row(kind,metadata,asset,task_date,key,name)
            if candidate['days'] is not None or candidate['expiry_date']:rows.append(candidate)
    return sorted(rows,key=lambda row:(0 if row['object_type']=='vCenter' else 1,row['name'],row['object_key']))


def _row(kind,entry,asset,collected_at,key,name):
    raw=entry.get('raw_evidence') or {};evidence=entry.get('evidence') or {}
    observed={**(asset.get('properties') or {}),**(raw.get('observed_detail') or {}),
              **(evidence.get('observed_detail') or {}),**(entry.get('observed_detail') or {})}
    prefix='host_' if kind=='HostSystem' else ''
    captured=_entry_capture(entry) or _date(asset.get('collected_at')) or _date(collected_at)
    expiry=_date(observed.get(prefix+'certificate_not_after') or observed.get(prefix+'certificate_expiration_date')
                 or observed.get(prefix+'certificate_expiry_date'))
    days=None
    for value in (observed.get(prefix+'certificate_days_remaining'),evidence.get('current_value'),
                  raw.get('current_value'),entry.get('current_value'),entry.get('current_observed'),entry.get('observed_value')):
        days=_days(value)
        if days is not None:break
    derived=False
    source=('ESXi 443 TLS 证书直接读取' if kind=='HostSystem' else 'vCenter 证书直接读取') if expiry else ''
    if expiry is None and days is not None and captured is not None:
        try:expiry=captured+timedelta(days=int(days));derived=True;source='按采集日期和保存的剩余天数推算'
        except (ValueError,OverflowError):pass
    if days is None and expiry is not None and captured is not None:days=(expiry-captured).days
    result_status=str(entry.get('result_status') or '');level=str(entry.get('risk_level') or '')
    if days is None and expiry is None:status='资料不足'
    elif result_status in {'unavailable','error','not_applicable','unknown',''}:status='资料不足'
    elif days is not None and days<0:status='已过期'
    elif level in {'P1','P2'}:status='即将过期'
    elif result_status=='passed':status='正常'
    else:status='资料不足'
    return {'object_type':kind,'object_key':key,'name':name or str(asset.get('object_name') or ''),
            'expiry_date':expiry.isoformat() if expiry else '', 'days':days,'status':status,'risk_level':level,
            'result_status':result_status,'derived':derived,'date_source':source,
            'collected_at':captured.isoformat() if captured else ''}


def report_certificate_details(report:Any, context:dict | None=None):
    context=context or {}
    inputs=getattr(report,'caliber_inputs',{}) or {};appendix=getattr(report,'appendix',{}) or {}
    captures=appendix.get('certificate_license_evidence') or context.get('certificate_license_evidence') or []
    records=inputs.get('object_results') or captures
    timing=appendix.get('run_timing') or context.get('run_timing') or {}
    run=context.get('run') or {}
    captured=(inputs.get('captured_at') or timing.get('started_at') or timing.get('finished_at')
              or run.get('started_at') or run.get('created_at'))
    rows=certificate_details(records,assets=(getattr(report,'asset_inventory',{}) or {}).get('details') or {},
                             collected_at=captured,capture_records=captures)
    # Report generation time is not authority to age a historical certificate.
    # Preserve omission of rows without either saved expiry or remaining days.
    return [row for row in rows if row['expiry_date'] or row['days'] is not None]
