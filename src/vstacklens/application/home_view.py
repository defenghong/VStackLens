"""Environment overview projections. Read on a worker; never change rule outcomes."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
import json
import math
import sqlite3

from vstacklens.db.inspection_scope import run_scope


def category_level(categories, record=None, category_ids=None):
    """Project saved priorities only; never infer a grade from a measured value."""
    aliases = {"Host": "HostSystem", "Cluster": "ClusterComputeResource", "ESXi Host": "HostSystem"}
    def matches(obj):
        if record is None:
            return True
        kind = aliases.get(obj.get("object_type"), obj.get("object_type"))
        expected = aliases.get(record.get("object_type"), record.get("object_type"))
        if kind and expected and kind != expected:
            return False
        key, target = obj.get("object_key"), record.get("object_key")
        if key and target:
            return str(key) == str(target)
        name = record.get("object_name")
        return bool(name and obj.get("object_name") == name)
    levels = [c.get("priority") for c in categories
              if (category_ids is None or c.get("category_id") in category_ids)
              and any(matches(o) for o in c.get("affected_objects") or [])]
    return next((p for p in ("P1", "P2", "P3") if p in levels), "text")


def number(value):
    return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def date_value(value):
    try:
        result = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return result if result.tzinfo else result.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _props(record):
    return record.get('properties') or {}


def normalize_records(records):
    """Resolve only saved paths/relations, including old snapshots."""
    records = [{**r, 'properties': dict(_props(r))} for r in records]
    clusters = {r.get('path') or r.get('object_path'): r['object_name'] for r in records if r['object_type'] == 'ClusterComputeResource'}
    hosts = {r['object_name']: r for r in records if r['object_type'] == 'HostSystem'}
    for r in records:
        p = r['properties']; location = p.get('asset_location') or ''
        if r['object_type'] == 'HostSystem':
            p['cluster_name'] = p.get('host_cluster_name') or p.get('cluster_name') or clusters.get(location)
        elif r['object_type'] == 'VirtualMachine':
            names = [part[3:] for part in str(location).split(' / ') if part.startswith('主机 ')]
            if not p.get('host_name') and len(names) == 1 and names[0] in hosts:
                p['host_name'] = names[0]
            host = hosts.get(p.get('host_name'))
            if host:
                p['cluster_name'] = p.get('cluster_name') or _props(host).get('cluster_name')
    return records


def memory_bytes(p):
    value = number(p.get('host_memory_bytes'))
    if value is None:
        mb = number(p.get('host_memory_capacity_mb'))
        value = mb * 1024 ** 2 if mb is not None else None
    return value if value is not None and value > 0 else None


def cluster_memory(hosts, cluster_props=None):
    """D-04: require valid capacities/usages and known eligibility, never fill zero."""
    cluster_props = cluster_props or {}; eligible = []; unknown = False
    maintenance = cluster_props.get('maintenance_hosts')
    for host in hosts:
        p = _props(host)
        if p.get('connection_state') != 'connected':
            if p.get('connection_state') in (None, ''):
                unknown = True
            continue
        mode = p.get('host_in_maintenance_mode')
        if mode is None and isinstance(maintenance, list):
            mode = host['object_name'] in maintenance
        if mode is None:
            unknown = True
            continue
        if mode:
            continue
        capacity, percent = memory_bytes(p), number(p.get('memory_usage_avg'))
        if capacity is None or percent is None:
            unknown = True
            continue
        eligible.append((capacity, capacity * percent / 100))
    total = sum(v[0] for v in eligible) if eligible and not unknown else None
    used = sum(v[1] for v in eligible) if total is not None else None
    remaining = total - max(v[0] for v in eligible) if total is not None and len(eligible) > 1 else None
    return {'host_count': len(eligible), 'total_bytes': total, 'used_bytes': used,
            'percent': used / total * 100 if total else None,
            'remaining_bytes': remaining, 'failure_percent': used / remaining * 100 if remaining else None,
            'missing_bytes': max(0, used - remaining) if remaining is not None else None}


def config_issue_text(issue, heartbeat_count=None):
    """One translation table; unknown/native English stays only in saved evidence."""
    kind = str(issue.get('type') or '')
    if kind.endswith('HostNoRedundantManagementNetworkEvent'):
        return {'short': '管理网络无冗余', 'text': '管理网络没有冗余', 'home': True}
    if kind == 'com.vmware.vc.HA.HeartbeatDatastoreNotSufficient':
        count = number(heartbeat_count)
        text = f'HA 心跳存储只有 {count:g} 个，少于要求的 2 个' if count is not None else 'HA 心跳存储不足'
        return {'short': 'HA 心跳存储不足', 'text': text, 'home': True}
    if kind.endswith('HostIsolationIpPingFailedEvent') or kind.startswith('das.') or '.HA.' in kind:
        return {'short': 'HA 配置提示', 'text': 'HA 配置提示', 'home': False}
    return None


def version_attention(name, hosts):
    builds = sorted({str(_props(h)['esxi_build']) for h in hosts if _props(h).get('esxi_build')})
    bios = []
    for model in {str(_props(h).get('host_model') or '') for h in hosts} - {''}:
        versions = {str(_props(h)['host_bios_version']) for h in hosts if _props(h).get('host_model') == model and _props(h).get('host_bios_version')}
        if len(versions) > 1:
            bios.extend(sorted(versions))
    mismatch_build = len(builds) > 1
    if not mismatch_build and not bios:
        return None
    title = '补丁和 BIOS 不一致' if mismatch_build and bios else '补丁不一致' if mismatch_build else 'BIOS 不一致'
    detail = []
    if mismatch_build: detail.append('ESXi ' + ' / '.join(builds))
    if bios: detail.append('BIOS ' + ' / '.join(dict.fromkeys(bios)))
    return {'kind': '版本', 'title': name + ' 主机' + title, 'detail': '，'.join(detail), 'target': name, 'asset_type': 'ClusterComputeResource'}


def predict(points, threshold, *, now=None):
    """D-06 thresholds concern capacity display, never inspection grading."""
    now = now or datetime.now(timezone.utc)
    valid = [(date_value(p['timestamp']), number(p.get('value'))) for p in points]
    valid = sorted((t, v) for t, v in valid if t is not None and v is not None and now - timedelta(days=120) <= t <= now)
    if len(valid) < 3 or (valid[-1][0] - valid[0][0]).total_seconds() < 14 * 86400:
        return None
    if valid[-1][1] >= threshold:
        return {'threshold': threshold, 'already_over': True, 'days': 0, 'text': f'当前已达 {threshold:g}%'}
    xs = [(t - valid[0][0]).total_seconds() / 86400 for t, _ in valid]
    ys = [v for _, v in valid]; xm = sum(xs) / len(xs); ym = sum(ys) / len(ys)
    denom = sum((x - xm) ** 2 for x in xs)
    slope = sum((x - xm) * (y - ym) for x, y in zip(xs, ys)) / denom if denom else 0
    days = (threshold - ys[-1]) / slope if slope > 0 else None
    if days is None or days > 730:
        return {'threshold': threshold, 'already_over': False, 'days': None, 'text': f'按目前增速 2 年内不到 {threshold:g}%'}
    return {'threshold': threshold, 'already_over': False, 'days': max(1, round(days)), 'text': f'约 {max(1, round(days))} 天到 {threshold:g}%'}


_SERIES_KEYS = ('asset_location', 'host_cluster_name', 'cluster_name', 'host_name', 'connection_state',
                'host_in_maintenance_mode', 'host_memory_bytes', 'host_memory_capacity_mb', 'memory_usage_avg',
                'maintenance_hosts', 'is_template', 'snapshots', 'datastore_cluster_names', 'datastore_host_names',
                'used_percent', 'datastore_host_count', 'datastore_capacity_gb')


@lru_cache(maxsize=2048)
def _run_metrics(db, run_id):
    columns = ','.join("COALESCE(json_extract(properties_json,'$.properties.%s'),json_extract(properties_json,'$.%s')) AS \"%s\"" % (k, k, k) for k in _SERIES_KEYS)
    with sqlite3.connect(Path(db).as_uri() + '?mode=ro', uri=True) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute('SELECT object_type,object_key,object_name,path,' + columns + ' FROM inventory_objects WHERE run_id=?', (run_id,)).fetchall()
    records = []
    for row in rows:
        p = {k: row[k] for k in _SERIES_KEYS}
        for key in ('maintenance_hosts', 'snapshots', 'datastore_cluster_names', 'datastore_host_names'):
            if isinstance(p[key], str):
                try: p[key] = json.loads(p[key])
                except ValueError: p[key] = None
        records.append({**{k: row[k] for k in ('object_type', 'object_key', 'object_name', 'path')}, 'properties': p})
    records = normalize_records(records)
    vms = [r for r in records if r['object_type'] == 'VirtualMachine' and not _props(r).get('is_template')]
    clusters = {r['object_name']: cluster_memory([h for h in records if h['object_type'] == 'HostSystem' and _props(h).get('cluster_name') == r['object_name']], _props(r))['percent'] for r in records if r['object_type'] == 'ClusterComputeResource'}
    stores = {r['object_name']: _props(r).get('used_percent') for r in records if r['object_type'] == 'Datastore'}
    inventory_known=bool(vms or any(r['object_type']=='HostSystem' for r in records))
    return {'vm_count': len(vms) if inventory_known else None,
            'snapshot_vm_count':sum(bool(_props(v).get('snapshots')) for v in vms) if inventory_known and all(isinstance(_props(v).get('snapshots'),list) for v in vms) else None,
            'clusters': clusters, 'stores': stores}


def environment_series(db, environment_id, *, service=None, risk_trend=None, environment_group=None):
    """Read saved metrics and the existing risk-count projection for the same real run IDs."""
    from contextlib import closing

    path = Path(db).resolve()
    if environment_group is not None:
        if environment_group.db_path != path or environment_id not in environment_group.member_ids:
            raise ValueError("环境组与所选数据库或档案不一致")
        predicate, bindings = run_scope(path, environment_id, environment_group)
    else:
        predicate, bindings = "r.vcenter_id=?", (environment_id,)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            f"SELECT r.run_id,COALESCE(r.finished_at,r.updated_at,r.created_at) ts FROM inspection_runs r "
            f"WHERE {predicate} AND r.run_status='success' ORDER BY ts,r.run_id",
            bindings,
        ).fetchall()
        if risk_trend is None and service is not None and rows:
            scope = {"environment_group": environment_group} if environment_group is not None else {}
            risk_trend = service._risk_trend(
                conn, limit=max(10000, len(rows)), run_id=rows[-1]["run_id"], include_early=True, **scope,
            )
    risk_by_id = {row["run_id"]: row for row in risk_trend or []}
    result = []
    for row in rows:
        run_id = row["run_id"]
        risk = risk_by_id.get(run_id)
        metrics = _run_metrics(str(path), run_id)
        result.append({
            "run_id": run_id, "timestamp": row["ts"], **metrics,
            "early": risk.get("early", False) if risk else True,
            "problem_count": risk.get("risk_total") if risk else None,
            "risk_counts": risk.get("risk_counts") if risk else None,
        })
    return result


def os_family(value):
    text = str(value or '')
    for needle, label in (('red hat', 'Red Hat'), ('rhel', 'Red Hat'), ('ubuntu', 'Ubuntu'),
                          ('windows server', 'Windows Server'), ('windows 1', 'Windows 10/11'),
                          ('photon', 'Photon OS'), ('centos', 'CentOS'), ('debian', 'Debian')):
        if needle in text.lower(): return label
    return '其他'


def build_from_records(records, *, caliber=None, evidence=None, timestamp=None, trends=None, now=None):
    """Pure D-07 model, shared by overview and completion. No database in widgets."""
    from vstacklens.application.home_facts import attention_facts, cluster_storage
    records = normalize_records(records)
    caliber = caliber or {}
    trends = trends or []
    hosts = [r for r in records if r['object_type'] == 'HostSystem']
    vms = [r for r in records if r['object_type'] == 'VirtualMachine' and _props(r).get('is_template') is not True]
    stores = [r for r in records if r['object_type'] == 'Datastore']
    cluster_records = [r for r in records if r['object_type'] == 'ClusterComputeResource']
    clusters = []
    attention = []
    host_rows = []
    categories = caliber.get('categories') or []
    details = attention_facts(caliber)
    cluster_names = Counter((record['object_name'] for record in cluster_records))
    for cluster in cluster_records:
        name = cluster['object_name']
        p = _props(cluster)
        hs = [h for h in hosts if _props(h).get('cluster_name') == name]
        cvms = [v for v in vms if _props(v).get('cluster_name') == name]
        mem = cluster_memory(hs, p)
        (vsan_enabled, relevant_stores) = cluster_storage(cluster, hs, stores,
            name_is_unique=cluster_names[name] == 1)
        cpu_caps = [
            number(_props(h).get('host_cpu_capacity_mhz'))
            or (number(_props(h).get('host_cpu_cores')) or 0) * (number(_props(h).get('host_cpu_mhz')) or 0)
            or None
            for h in hs
        ]
        cpu_known = bool(hs) and all(
            (c is not None and number(_props(h).get('cpu_usage_avg')) is not None for h, c in zip(hs, cpu_caps)))
        cpu_total = sum(cpu_caps) if cpu_known else None
        cpu_used = sum((c * _props(h)['cpu_usage_avg'] / 100 for h, c in zip(hs, cpu_caps))) if cpu_known else None
        store_caps = [number(_props(s).get('datastore_capacity_gb')) for s in relevant_stores]
        store_used = [number(_props(s).get('datastore_used_gb')) for s in relevant_stores]
        disk_total = sum(store_caps) if store_caps and all((x is not None for x in store_caps)) else None
        disk_used = sum(store_used) if store_used and all((x is not None for x in store_used)) else None
        host_count = (
            p.get('host_count')
            if p.get('host_count') is not None
            else len(hs) if all((_props(h).get('cluster_name') for h in hosts)) else None
        )
        vm_count = (
            p.get('vm_count')
            if p.get('vm_count') is not None
            else len(cvms) if all((_props(v).get('cluster_name') for v in vms)) else None
        )
        entry = {
            'name': name,
            'key': cluster['object_key'],
            'host_count': host_count,
            'vm_count': vm_count,
            'properties': p,
            'memory': mem,
            'cpu_total_mhz': cpu_total,
            'cpu_used_mhz': cpu_used,
            'cpu_percent': cpu_used / cpu_total * 100 if cpu_total else None,
            'storage_total_gb': disk_total,
            'storage_used_gb': disk_used,
            'storage_percent': disk_used / disk_total * 100 if disk_total else None,
            'versions': sorted({_props(h)['esxi_version'] for h in hs if _props(h).get('esxi_version')}),
            'models': sorted({_props(h)['host_model'] for h in hs if _props(h).get('host_model')}),
        }
        for metric, ids in (('cpu', {'CLUSTER-CPU', 'HOST-CPU'}), ('memory', {'HOST-MEMORY'})):
            roles = [category_level(categories, target, ids) for target in [cluster, *hs]]
            entry[metric + '_role'] = next((p for p in ('P1','P2','P3') if p in roles), 'text')
        store_roles = [category_level(categories, target, {'DS-CAPACITY', 'VSAN-CAPACITY'}) for target in [cluster, *relevant_stores]]
        entry['storage_role'] = next((p for p in ('P1','P2','P3') if p in store_roles), 'text')
        entry['ha_role'] = category_level(categories, cluster, {'CLUSTER-HA'})
        entry['drs_role'] = category_level(categories, cluster, {'CLUSTER-DRS'})
        entry['vsan_enabled'] = vsan_enabled
        clusters.append(entry)
        if mem['failure_percent'] is not None and mem['failure_percent'] > 100:
            attention.append({
                'kind': '容量',
                'title': name + ' 一台主机故障后，内存不够接管',
                'detail': f'内存缺 {(mem['missing_bytes'] or 0) / 1024 ** 3:.0f} GB，剩余 {
                        max(0, mem['host_count'] - 1)} 台只有 {mem['remaining_bytes'] / 1024 ** 3:.0f} GB',
                'target': name,
                'asset_type': 'ClusterComputeResource',
                'sort': 0,
            })
        hint = version_attention(name, hs)
        if hint:
            attention.append({**hint, 'sort': 4})
        issue_lines = []
        for issue in p.get('cluster_config_issues') or []:
            text = config_issue_text(issue, p.get('ha_heartbeat_datastore_count'))
            if text and text['home']:
                issue_lines.append(text['text'])
        for h in hs:
            for issue in _props(h).get('host_config_issues') or []:
                text = config_issue_text(issue, p.get('ha_heartbeat_datastore_count'))
                if text and text['home']:
                    issue_lines.append(text['text'])
        if issue_lines:
            distinct = list(dict.fromkeys(issue_lines))
            attention.append({
                'kind': 'vCenter',
                'title': name + ' ' + distinct[0],
                'detail': '；'.join(distinct[1:]),
                'target': name,
                'asset_type': 'ClusterComputeResource',
                'sort': 3,
            })
    for h in hosts:
        p = _props(h)
        state = p.get('connection_state')
        status = '正常' if state == 'connected' else '资料不足'
        level = 'ok' if state == 'connected' else 'none'
        cluster = next((c for c in cluster_records if c['object_name'] == p.get('cluster_name')), None)
        maintenance = _props(cluster or {}).get('maintenance_hosts')
        in_maintenance = p.get('host_in_maintenance_mode')
        if in_maintenance is None and isinstance(maintenance, list):
            in_maintenance = h['object_name'] in maintenance
        if state in {'disconnected', 'notResponding'}:
            status = '断开'
        elif in_maintenance:
            status = '维护模式'
        else:
            hints = [
                config_issue_text(x, _props(cluster or {}).get('ha_heartbeat_datastore_count'))
                for x in p.get('host_config_issues') or []
            ]
            hint = next((x for x in hints if x), None)
            if hint:
                status = hint['short']
            else:
                related = [
                    c
                    for c in categories
                    if any(
                        (str(o.get('object_name')) == h['object_name'] for o in c.get('affected_objects') or []))
                ]
                if related:
                    status = str(related[0].get('title') or '需关注')
                    if any((c.get('category_id') == 'HOST-MANAGEMENT-SERVICE' for c in related)):
                        status = 'SSH 开启' if p.get('ssh_running') else 'ESXi Shell 开启'
        level = category_level(categories, h)
        hvms = [v for v in vms if _props(v).get('host_name') == h['object_name']]
        host_rows.append({
            **h,
            'cluster': p.get('cluster_name'),
            'status': status,
            'status_level': level,
            'cpu_role': category_level(categories, h, {'HOST-CPU'}),
            'memory_role': category_level(categories, h, {'HOST-MEMORY'}),
            'vm_count': len(hvms) if any((_props(v).get('host_name') for v in vms)) else None,
            'vm_running': (
                sum((_props(v).get('power_state') == 'poweredOn' for v in hvms))
                if any((_props(v).get('host_name') for v in vms))
                    and all(
                    (_props(v).get('power_state') in {'poweredOn', 'poweredOff', 'suspended'} for v in hvms))
                else None
            ),
        })
    for category in categories:
        priority = category.get('priority')
        title = category.get('title') or '巡检问题'
        if priority in {'P1', 'P2', 'P3'}:
            attention.append({
                'kind': priority,
                'title': title,
                'detail': details.get(category.get('category_id'), '资料不足'),
                'category_id': category.get('category_id'),
                'target': category.get('category_id'),
                'sort': 1 if priority == 'P1' else 2 if priority == 'P2' else 5,
                'affected': category.get('affected_object_count') or 0,
            })
    for s in stores:
        if (number(_props(s).get('used_percent')) or 0) >= 90:
            attention.append({
                'kind': '容量',
                'title': s['object_name'] + ' 使用率达到 ' + f'{_props(s)['used_percent']:g}%',
                'detail': '',
                'target': s['object_name'],
                'asset_type': 'Datastore',
                'sort': 0,
            })
    assets = {kind: [r for r in records if r['object_type'] == kind] for kind in ('vCenter', 'HostSystem')}
    from vstacklens.reports.certificate_details import certificate_details
    from vstacklens.reports.license_evidence import license_details
    certs = certificate_details(evidence or [], assets=assets, collected_at=timestamp)
    licenses = license_details(evidence or [], assets=assets, collected_at=timestamp)
    reported_expiry = {
        (o.get('object_type'), o.get('object_name'))
        for c in categories
        if set(c.get('rule_ids') or []).intersection({'VSL-VC-005', 'VSL-VC-006', 'VSL-HOST-008', 'VSL-HOST-023'})
        for o in c.get('affected_objects') or []
    }
    certificate_attention = []
    for row in certs + licenses:
        if (row.get('object_type'), row.get('name')) in reported_expiry:
            continue
        days_text = str(row.get('days') or '')
        try:
            days = int(days_text.split()[0])
        except (ValueError, IndexError):
            days = None
        if row.get('status') in {'已过期', '即将过期'} or (days is not None and days <= 90):
            certificate_attention.append({
                'kind': '证书',
                'title': str(row.get('name') or '证书与授权') + ' ' + str(row.get('status') or '需关注'),
                'detail': str(row.get('expiry_date') or '资料不足'),
                'target': row.get('object_key'),
                'asset_type': row.get('object_type'),
                'sort': 2.5,
            })
    attention.extend(certificate_attention)
    forecasts = []
    for cluster in clusters:
        points = [{'timestamp': t['timestamp'], 'value': t['clusters'].get(cluster['name'])} for t in trends]
        prediction = predict(points, 90, now=now)
        forecasts.append({'kind': 'memory', 'target': cluster['name'], 'points': points, 'forecast': prediction})
        if prediction and (not prediction['already_over']) and (prediction['days'] is not None) and (
            prediction['days'] <= 90):
            detail = forecast_detail(points, '内存', prediction, now=now)
            previous = next(
                (a for a in attention if a['kind'] == '容量' and a.get('target') == cluster['name']
                    and (a.get('asset_type') == 'ClusterComputeResource')), None)
            if previous:
                previous['detail'] = detail
            else:
                attention.append({
                    'kind': '容量',
                    'title': cluster['name'] + ' 内存 ' + prediction['text'],
                    'detail': detail,
                    'target': cluster['name'],
                    'asset_type': 'ClusterComputeResource',
                    'sort': 0,
                })
    for store in stores:
        points = [{'timestamp': t['timestamp'], 'value': t['stores'].get(store['object_name'])} for t in trends]
        for threshold in (75, 90):
            prediction = predict(points, threshold, now=now)
            forecasts.append({
                'kind': 'storage',
                'target': store['object_name'],
                'threshold': threshold,
                'points': points,
                'forecast': prediction,
            })
            if threshold == 90 and prediction and (not prediction['already_over']) and (
                prediction['days'] is not None) and (prediction['days'] <= 90):
                attention.append({
                    'kind': '容量',
                    'title': store['object_name'] + ' ' + prediction['text'],
                    'detail': forecast_detail(points, '存储', prediction, now=now),
                    'target': store['object_name'],
                    'asset_type': 'Datastore',
                    'sort': 0,
                })
    attention.sort(key=lambda x: (x.get('sort', 99), -x.get('affected', 0), x['title']))
    capacities = [memory_bytes(_props(h)) for h in hosts]
    memory_known = bool(hosts) and all(
        (v is not None and number(_props(h).get('memory_usage_avg')) is not None for h,
            v in zip(hosts, capacities)))
    total_mem = sum(capacities) if memory_known else None
    used_mem = (
        sum((c * _props(h)['memory_usage_avg'] / 100 for h, c in zip(hosts, capacities)))
        if memory_known
        else None
    )
    cpu_total = (
        sum((c['cpu_total_mhz'] for c in clusters))
        if clusters and all((c['cpu_total_mhz'] is not None for c in clusters))
        else None
    )
    cpu_used = sum((c['cpu_used_mhz'] for c in clusters)) if cpu_total is not None else None
    disk_total = (
        sum((_props(s)['datastore_capacity_gb'] for s in stores))
        if stores and all((number(_props(s).get('datastore_capacity_gb')) is not None for s in stores))
        else None
    )
    disk_used = (
        sum((_props(s)['datastore_used_gb'] for s in stores))
        if disk_total is not None and all((number(_props(s).get('datastore_used_gb')) is not None for s in stores))
        else None
    )
    vm_stats = {
        'total': len(vms),
        'running': sum((_props(v).get('power_state') == 'poweredOn' for v in vms)),
        'off': sum((_props(v).get('power_state') == 'poweredOff' for v in vms)),
        'vcpu_running': (
            sum((_props(v)['vcpu_count'] for v in vms if _props(v).get('power_state') == 'poweredOn'))
            if all(
                (number(_props(v).get('vcpu_count')) is not None for v in vms
                if _props(v).get('power_state') == 'poweredOn'))
            else None
        ),
        'snapshots': sum((bool(_props(v).get('snapshots')) for v in vms)),
        'iso': sum((_props(v).get('iso_mounted') is True for v in vms)),
    }
    if any((_props(v).get('power_state') not in {'poweredOn', 'poweredOff', 'suspended'} for v in vms)):
        vm_stats['running'] = vm_stats['off'] = vm_stats['vcpu_running'] = None
    if any((not isinstance(_props(v).get('snapshots'), list) for v in vms)):
        vm_stats['snapshots'] = None
    if any((not isinstance(_props(v).get('iso_mounted'), bool) for v in vms)):
        vm_stats['iso'] = None
    return {
        'hosts': sorted(host_rows, key=lambda x: (x.get('cluster') or '', x['object_name'])),
        'vms': vms,
        'stores': sorted(stores, key=lambda x: -(number(_props(x).get('used_percent')) or 0)),
        'clusters': sorted(clusters, key=lambda x: -(x['memory']['failure_percent'] or -1)),
        'certificates': certs,
        'licenses': licenses,
        'attention': attention[:5],
        'all_attention': attention,
        'caliber': caliber,
        'trends': trends,
        'forecasts': forecasts,
        'vm_stats': vm_stats,
        'os_counts': dict(
            Counter(
                (os_family(_props(v).get('guest_os_actual') or _props(v).get('guest_os_configured'))
                for v in vms))),
        'cpu': {
            'total_mhz': cpu_total,
            'used_mhz': cpu_used,
            'percent': cpu_used / cpu_total * 100 if cpu_total else None,
        },
        'memory': {
            'total_bytes': total_mem,
            'used_bytes': used_mem,
            'percent': used_mem / total_mem * 100 if total_mem else None,
        },
        'storage': {
            'total_gb': disk_total,
            'used_gb': disk_used,
            'percent': disk_used / disk_total * 100 if disk_total else None,
        },
        'visible_host_columns': {
            key: any((_props(h).get(key) is not None for h in hosts))
            for key in ('host_model', 'esxi_version', 'esxi_build', 'host_bios_version', 'host_uptime_seconds',
                'host_memory_bytes')},
        'records': records,
    }


def build_home_view(
    db,
    environment_id=None,
    *,
    service=None,
    run_id=None,
    records=None,
    evidence=None,
    now=None,
    caliber=None,
    risk_trend=None,
    product_data=None,
    environment_group=None,
):
    """One read-only worker entry supplies both home and inspection completion."""
    from contextlib import closing
    from vstacklens.application.report_names import archive_address, environment_display_name

    path = Path(db).resolve()
    if not path.is_file():
        return {"has_data": False}
    if environment_group is not None:
        if environment_group.db_path != path:
            raise ValueError("环境组与所选数据库不一致")
        if environment_id is not None and environment_id not in environment_group.member_ids:
            raise ValueError("档案不属于所选环境组")
        if run_id is not None and not environment_group.contains(run_id):
            raise ValueError("巡检任务不属于所选环境组")
        environment_id = environment_group.representative_id
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        if environment_id is not None:
            env = conn.execute("SELECT * FROM vcenters WHERE vcenter_id=?", (environment_id,)).fetchone()
        elif run_id is not None:
            env = conn.execute(
                """
                SELECT v.* FROM vcenters v
                JOIN inspection_runs r ON r.vcenter_id=v.vcenter_id
                WHERE r.run_id=?
                """,
                (run_id,),
            ).fetchone()
        else:
            env = conn.execute(
                """
                SELECT v.* FROM vcenters v
                LEFT JOIN inspection_runs r ON r.vcenter_id=v.vcenter_id
                GROUP BY v.vcenter_id
                ORDER BY MAX(COALESCE(r.finished_at,r.updated_at,r.created_at)) DESC, v.vcenter_id
                LIMIT 1
                """
            ).fetchone()
        if env is None:
            return {"has_data": False}
        archive_id = env["vcenter_id"]
        display_name = environment_display_name(env["name"], archive_address(env["host"], env["port"]))
        if environment_group is not None:
            display_name = environment_group.display_name
            predicate, bindings = run_scope(path, environment_id, environment_group)
        else:
            predicate, bindings = "r.vcenter_id=?", (archive_id,)
        run = conn.execute(
            "SELECT r.*, COALESCE(r.finished_at,r.updated_at,r.created_at) ts "
            f"FROM inspection_runs r WHERE {predicate} AND r.run_status='success' "
            "AND (? IS NULL OR r.run_id=?) ORDER BY ts DESC,r.run_id DESC LIMIT 1",
            (*bindings, run_id, run_id),
        ).fetchone()
        if run is None:
            empty = {"has_data": False, "environment_id": archive_id, "environment_name": display_name}
            if environment_group is not None:
                empty["group_key"] = environment_group.key
            return empty
        latest = conn.execute(
            "SELECT r.run_id,r.run_status,COALESCE(r.finished_at,r.updated_at,r.created_at) ts "
            f"FROM inspection_runs r WHERE {predicate} ORDER BY ts DESC,r.run_id DESC LIMIT 1",
            bindings,
        ).fetchone()
        if records is None:
            records = []
            rows = conn.execute(
                "SELECT object_type,object_key,object_name,path,properties_json FROM inventory_objects WHERE run_id=?",
                (run["run_id"],),
            )
            for row in rows:
                payload = json.loads(row["properties_json"] or "{}")
                record = {key: row[key] for key in ("object_type", "object_key", "object_name", "path")}
                record["properties"] = payload.get("properties", payload)
                records.append(record)
        report_names = [
            row[0] for row in conn.execute(
                "SELECT DISTINCT rep.report_name FROM reports rep JOIN inspection_runs r ON r.run_id=rep.run_id "
                f"WHERE {predicate}", bindings,
            )
        ]

    if service is None:
        from vstacklens.application.inspection_service import InspectionService

        service = InspectionService(config_path=path.parent / "home-read-config.json")
        service._desktop_summary_only = True
    selected_run = run["run_id"]
    if caliber is None:
        caliber = service.get_customer_caliber_summary(path, selected_run)
    if "categories" not in caliber:
        caliber = service.get_customer_caliber(path, selected_run)
    # The existing risk-count projection remains the only source of trend counts.
    trends = environment_series(
        path, archive_id, service=service, risk_trend=risk_trend, environment_group=environment_group,
    )
    if evidence is None:
        evidence = service.list_certificate_license_evidence(path, selected_run)
    model = build_from_records(records, caliber=caliber, evidence=evidence, timestamp=run["ts"], trends=trends, now=now)
    model.update(
        has_data=True,
        environment_id=archive_id,
        environment_name=display_name,
        address=env["host"],
        run_id=selected_run,
        timestamp=run["ts"],
        latest=dict(latest) if latest else None,
        report_names=report_names,
    )
    if environment_group is not None:
        model["group_key"] = environment_group.key
        model["run_environment_id"] = run["vcenter_id"]
    model = _home_sections(model)
    previous = [
        point for point in trends
        if not point.get("early") and point["run_id"] != selected_run and point["timestamp"] < run["ts"]
    ]
    if caliber.get("state") == "complete" and previous:
        baseline = previous[-1]
        prior = service.get_customer_caliber(path, baseline["run_id"])
        if prior.get("state") == "complete":
            comparison = category_changes(caliber, prior)
            comparison["timestamp"] = baseline["timestamp"]
            comparison["run_id"] = baseline["run_id"]
            comparison["summary"] = (
                f"比 {str(baseline['timestamp'])[5:10]} 巡检　解决 {comparison['resolved']} 类　"
                f"变差 {comparison['worse']} 类　新增 {comparison['new']} 类"
            )
            model["comparison"] = comparison
            model["problem_rows"] = comparison["rows"]
    model["product_modules"] = []
    for combined in (product_data or {}).get("runs", {}).values():
        modules = (combined or {}).get("modules", [])
        references_selected_run = any(
            (check.get("values") or {}).get("legacy_run_id") == selected_run
            for module in modules if module.get("product") == "vcenter"
            for check in module.get("checks", [])
        )
        if references_selected_run:
            model["product_modules"] = [module for module in modules if module.get("product") in {"nsx", "avi"}]
            model["integrated_run_id"] = combined.get("run_id")
            break
    model["product_facts"] = [
        "NSX " + str(module.get("version") or "资料不足") if module["product"] == "nsx"
        else "AVI " + str(module.get("target_address") or module.get("target_name") or "资料不足")
        for module in model["product_modules"]
    ]
    from vstacklens.products.risk_summary import with_product_summary
    return with_product_summary(model, model['product_modules'])


def _day_number(row):
    import re
    match=re.match(r'^(-?\d+)',str(row.get('days') or ''))
    return int(match.group(1)) if match else None


def _home_sections(model):
    """Finish the single home payload; renderers format no independent counts."""
    from collections import Counter
    hosts = model['hosts']
    vms = model['vms']
    clusters = model['clusters']
    stores = model['stores']
    vm = model['vm_stats']
    cpu = model['cpu']
    mem = model['memory']
    disk = model['storage']
    offline = sum((_props(h).get('connection_state') in {'disconnected', 'notResponding'} for h in hosts))
    maintenance = sum((h.get('status') == '维护模式' for h in hosts))
    host_note = (
        f'{len(clusters)} 个集群 · 全部在线'
        if not offline and (not maintenance)
        else f'{offline} 台断开' if offline else f'{maintenance} 台维护模式'
    )
    if not hosts:
        host_note = ''
    elif any(
        (_props(h).get('connection_state') not in {'connected', 'disconnected', 'notResponding'} for h in hosts)):
        host_note = '资料不足'
    certs = list(model['certificates'])
    licenses = model['licenses']
    all_expiry = certs + licenses
    dated = [(_day_number(r), r) for r in all_expiry if _day_number(r) is not None]
    expired = sum((days < 0 for days, _ in dated))
    warning = sum((days <= 90 for days, _ in dated))
    unknown = any((r.get('status') == '资料不足' for r in all_expiry))
    verdict = '已过期' if expired else '需关注' if warning else '资料不足' if unknown or not all_expiry else '正常'
    nearest = min((d for d, _ in dated), default=None)
    expiry_note = f'{expired} 项已过期' if expired else f'最近 {nearest} 天后到期' if nearest is not None else ''

    def fmt(v):
        return None if v is None else round(v)

    def usage_note(used, total, divisor=1, unit='', decimals=0):
        return (
            '资料不足'
            if used is None or total is None
            else f'{used / divisor:.{decimals}f} / {total / divisor:.{decimals}f} {unit}'
        )
    model['kpis'] = [
        {
            'key': 'HostSystem',
            'title': 'ESXi 主机',
            'value': len(hosts) if hosts else None,
            'unit': ' 台',
            'note': host_note,
            'role': category_level(model['caliber'].get('categories') or [], category_ids={c.get('category_id') for c in model['caliber'].get('categories') or [] if str(c.get('category_id')).startswith('HOST-')}),
        },
        {
            'key': 'VirtualMachine',
            'title': '虚拟机',
            'value': vm['total'],
            'unit': ' 台',
            'note': (
                f'运行 {vm['running']} · 关机 {vm['off']}'
                if vm['running'] is not None and vm['off'] is not None
                else '资料不足'
            ),
        },
        {
            'key': 'cpu',
            'title': 'CPU',
            'value': fmt(cpu['percent']),
            'unit': '%',
            'note': usage_note(cpu['used_mhz'], cpu['total_mhz'], 1000, 'GHz'),
        },
        {
            'key': 'memory',
            'title': '内存',
            'value': fmt(mem['percent']),
            'unit': '%',
            'note': usage_note(mem['used_bytes'], mem['total_bytes'], 1024 ** 3, 'GB'),
        },
        {
            'key': 'Datastore',
            'title': '存储',
            'value': fmt(disk['percent']),
            'unit': '%',
            'note': usage_note(disk['used_gb'], disk['total_gb'], 1024, 'TB', 1),
        },
        {
            'key': 'certificate',
            'title': '证书与授权',
            'value': verdict,
            'unit': '',
            'note': expiry_note,
            'role': category_level(model['caliber'].get('categories') or [], category_ids={c.get('category_id') for c in model['caliber'].get('categories') or [] if 'CERTIFICATE' in str(c.get('category_id')) or 'LICENSE' in str(c.get('category_id'))}),
        },
    ]
    categories = model['caliber'].get('categories') or []
    metric_categories = {
        'cpu': {'HOST-CPU', 'CLUSTER-CPU'},
        'memory': {'HOST-MEMORY'},
        'Datastore': {'DS-CAPACITY', 'VSAN-CAPACITY'},
    }
    for k in model['kpis']:
        if k['key'] in metric_categories:
            k['role'] = category_level(categories, category_ids=metric_categories[k['key']])
    for store in model['stores']:
        store['role'] = category_level(categories, store, {'DS-CAPACITY', 'VSAN-CAPACITY'})
    for cert in certs:
        cert['role'] = category_level(categories, cert, {
            c.get('category_id') for c in categories if 'CERTIFICATE' in str(c.get('category_id'))})
    grouped = [r for r in certs if r.get('object_type') == 'HostSystem']
    others = [r for r in certs if r.get('object_type') != 'HostSystem']
    if grouped:
        known = sorted(grouped, key=lambda r: _day_number(r) if _day_number(r) is not None else 10 ** 9)
        first = dict(known[0])
        first['role'] = next((p for p in ('P1','P2','P3') if any(r.get('role') == p for r in grouped)), 'text')
        first['name'] = f'ESXi 主机证书 ×{len(grouped)}'
        first['expiry_date'] = str(first.get('expiry_date') or '资料不足') + (
            ' 起' if first.get('expiry_date') not in {None, '资料不足'} else '')
        if any((_day_number(r) is None for r in grouped)):
            first['days'] = '资料不足'
            first['status'] = '资料不足'
        others.append(first)
    model['certificate_rows'] = sorted(others,
        key=lambda r: _day_number(r) if _day_number(r) is not None else 10 ** 9)
    model['certificate_verdict'] = verdict
    model['certificate_attention_count'] = warning
    rows = []
    for c in model['caliber'].get('categories') or []:
        title = c.get('title') or c.get('name') or '巡检问题'
        rows.append({
            'key': c.get('category_id'),
            'priority': c.get('priority'),
            'title': title,
            'count': c.get('affected_object_count'),
            'unit': '个',
            'category': c,
        })
    model['problem_rows'] = rows
    model['health_label'] = str(model['caliber'].get('health', {}).get('label') or '资料不足').replace('旧口径', '早期巡检')
    model['vm_panels'] = {
        'os': [
            (name, count, count / max(model['os_counts'].values(), default=1) * 100)
            for (name, count) in sorted(model['os_counts'].items(), key=lambda x: (x[0] == '其他', -x[1]))[:6]
        ],
        'disk': [
            (v['object_name'], _props(v).get('storage_committed_bytes'))
            for v in sorted(vms, key=lambda v: -(number(_props(v).get('storage_committed_bytes')) or -1))
            if number(_props(v).get('storage_committed_bytes')) is not None][:5],
        'snapshots': [
            (v['object_name'], _props(v).get('snapshot_age_days_max'))
            for v in sorted(vms, key=lambda v: -(number(_props(v).get('snapshot_age_days_max')) or -1))
            if _props(v).get('snapshots') and number(_props(v).get('snapshot_age_days_max')) is not None][:5],
    }
    cards = []
    if len(model['trends']) >= 3:
        if clusters:
            c = max(clusters, key=lambda c: c['memory']['percent'] if c['memory']['percent'] is not None else -1)
            entry = next((f for f in model['forecasts'] if f['kind'] == 'memory' and f['target'] == c['name']),
                None)
            if entry and any((p['value'] is not None for p in entry['points'])):
                cards.append({'title': c['name'] + ' 内存', **entry, 'threshold': 90, 'unit': '%'})
        shared = [
            s
            for s in stores
            if (_props(s).get('datastore_host_count') or _props(s).get('attached_host_count') or 0) >= 2
        ]
        if shared:
            s = max(shared, key=lambda s: number(_props(s).get('used_percent')) or -1)
            entry = next(
                (f for f in model['forecasts'] if f['kind'] == 'storage' and f['target'] == s['object_name']
                    and (f.get('threshold') == 75)), None)
            if entry and any((p['value'] is not None for p in entry['points'])):
                cards.append({'title': s['object_name'] + ' 使用率', **entry, 'unit': '%'})
        cards.append({
            'title': '虚拟机数量',
            'points': [{'timestamp': t['timestamp'], 'value': t['vm_count']} for t in model['trends']],
            'forecast': None,
            'threshold': None,
            'unit': '台',
        })
    model['trend_cards'] = cards
    center = next((r for r in model['records'] if r['object_type'] == 'vCenter'), None)
    p = _props(center or {})
    paths = [(r.get('path') or '').split(' / ') for r in model['records']]
    dcs = sorted({parts[1] for parts in paths if len(parts) >= 2})
    model['facts'] = {'version': p.get('version'), 'build': p.get('build'), 'datacenters': '、'.join(dcs)}
    for c in clusters:
        m = c['memory']
        c['meta'] = ' · '.join(
            ([f'{c['host_count']} 台主机'] if c['host_count'] is not None else []) + (
                [f'{c['vm_count']} 台虚拟机'] if c['vm_count'] is not None else []) + (
                ['ESXi ' + ' / '.join(c['versions'])] if c['versions'] else []) + (
                [' / '.join(c['models'])] if c['models'] else []))
        c['cpu_detail'] = '资料不足' if c['cpu_total_mhz'] is None else f'{c['cpu_total_mhz'] / 1000:.0f} GHz'
        c['memory_detail'] = usage_note(m['used_bytes'], m['total_bytes'], 1024 ** 3, 'GB')
        c['storage_detail'] = usage_note(c['storage_used_gb'], c['storage_total_gb'], 1024, 'TB', 1)
        c['failure_note'] = '资料不足'
        if m['host_count'] == 1:
            c['failure_note'] = '只有 1 台主机'
        elif m['failure_percent'] is not None:
            n = m['host_count'] - 1
            c['failure_note'] = (
                f'剩余 {n} 台主机能接管'
                if m['failure_percent'] <= 90
                else (
                    f'剩余 {n} 台主机能接管，余量不足 10%'
                    if m['failure_percent'] <= 100
                    else f'内存缺 {m['missing_bytes'] / 1024 ** 3:.0f} GB，剩余 {n} 台只有 {
                        m['remaining_bytes'] / 1024 ** 3:.0f} GB'
                )
            )
    model['visible_host_columns']['host_memory_bytes'] = any((memory_bytes(_props(h)) is not None for h in hosts))
    model['extra_clusters'] = max(0, len(clusters) - 4)
    for row in model['certificate_rows']:
        days = _day_number(row)
        row['days_text'] = (
            '资料不足'
            if days is None
            else (
                '已过期'
                if days < 0
                else f'{days / 365:.1f}'.removesuffix('.0') + ' 年' if days >= 365 else f'{days} 天'
            )
        )
        row['role'] = row.get('role', 'text')
        if row.get('object_type') == 'vCenter':
            row['name'] = 'vCenter 证书'
    for card in cards:
        valid = [v for v in card['points'] if v.get('value') is not None]
        card['value'] = valid[-1]['value'] if valid else None
        card['first_caption'] = (
            f'{str(valid[0]['timestamp'])[5:10]} 为 {valid[0]['value']:.0f}{card['unit']}'
            if valid
            else ''
        )
        card['conclusion'] = (card.get('forecast') or {}).get('text', '')
    model['comparison'] = None
    model['storage_title'] = (
        f'{len(stores)} 个，最高 {max((_props(v)['used_percent'] for v in stores)):.0f}%'
        if stores and all((number(_props(v).get('used_percent')) is not None for v in stores))
        else f'{len(stores)} 个，资料不足' if stores else '资料不足'
    )
    return model

def category_changes(current, previous):
    """Display-only category deltas; preserve both saved judgments and totals."""
    current_rows={r['category_id']:r for r in current.get('categories',[]) if r.get('category_id')}
    prior_rows={r['category_id']:r for r in previous.get('categories',[]) if r.get('category_id')}
    result={'new':0,'resolved':0,'worse':0,'better':0,'unchanged':0,'rows':[]}
    for key, item in current_rows.items():
        prior=prior_rows.get(key);count=item.get('affected_object_count');old=prior.get('affected_object_count') if prior else None
        change='new' if prior is None else 'worse' if count is not None and old is not None and count>old else 'better' if count is not None and old is not None and count<old else 'unchanged'
        result[change]+=1
        caption={'new':'新增','worse':'变差','better':'改善','unchanged':'未变化'}[change]
        if change in {'worse','better'}:caption+=f'　{old} → {count} 个'
        result['rows'].append({'key':key,'priority':item.get('priority'),'title':item.get('title') or item.get('name') or '巡检问题','count':count,'unit':'个','change':change,'change_text':caption,'category':item})
    for key,item in prior_rows.items():
        if key in current_rows:continue
        result['resolved']+=1
        names='、'.join(str(v.get('object_name') or '') for v in (item.get('affected_objects') or [])[:2])
        result['rows'].append({'key':key,'priority':item.get('priority'),'title':item.get('title') or item.get('name') or '巡检问题','count':0,'unit':'个','change':'resolved','change_text':'已解决　'+names,'resolved':True,'category':item})
    return result


def forecast_detail(points, label, prediction, *, now=None):
    valid=[p for p in points if p.get('value') is not None and date_value(p['timestamp']) is not None]
    if not valid:return prediction['text']
    span=max(0,((now or datetime.now(timezone.utc))-date_value(valid[0]['timestamp'])).days)
    duration=f'{span//30} 个月前' if span>=60 else f'{span//7} 周前' if span>=14 else f'{span} 天前'
    return f"{label}已用 {valid[-1]['value']:.0f}%，{duration} {valid[0]['value']:.0f}%，按这个速度{prediction['text']}"
