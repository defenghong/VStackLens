"""Present the accepted engine's current-log period interface without recollection."""
from datetime import datetime
import math
import re
from zoneinfo import ZoneInfo

from vstacklens.deep.customer_text import chinese_text


def duration_text(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        return '资料不足'
    days, remainder = divmod(round(value), 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, seconds = divmod(remainder, 60)
    parts = [f'{count} {unit}' for count, unit in ((days, '天'), (hours, '小时'), (minutes, '分')) if count]
    if seconds or not parts:
        parts.append(f'{seconds} 秒')
    return ' '.join(parts)


def clock_text(value):
    value = str(value or '').replace('（北京时间）', '')
    if not value or '无法判定' in value:
        return '资料不足'
    try:
        instant = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if instant.tzinfo:
            return instant.astimezone(ZoneInfo('Asia/Shanghai')).strftime('%Y-%m-%d %H:%M:%S')
        return '资料不足'
    except ValueError:
        pass
    value = re.sub(r'(\d{4})年(\d{2})月(\d{2})日', r'\1-\2-\3', value)
    return chinese_text(value)


def log_period_view(report):
    periods = [row for row in report.log_collection_periods if row.get('category') not in {'vpxd', 'vsan'}]
    if not periods:
        return {'summary': '日志周期资料不足。', 'rows': [], 'preview_count': 0, 'missing_count': 0}
    saved = report.log_collection_summary
    rows = []
    for row in periods:
        start, end = clock_text(row.get('actual_start')), clock_text(row.get('actual_end'))
        period = start + ' 至 ' + end if start != '资料不足' or end != '资料不足' else '时间范围资料不足'
        source = row.get('source') or '来源资料不足'
        if row.get('fallback_reason'):
            source += '；' + row['fallback_reason']
        complete = row.get('read_complete') is True
        note = chinese_text(str(row.get('reason') or row.get('status') or '资料不足'))
        if not complete and not note.startswith('资料不足'):
            note = '资料不足：' + note
        rows.append({'host': row.get('object') or '主机资料不足', 'category': row.get('category') or '日志类别资料不足',
                     'source': source, 'period': period, 'duration': duration_text(row.get('duration_seconds')),
                     'complete': complete, 'note': note, 'duration_seconds': row.get('duration_seconds')})
    rows.sort(key=lambda row: (row['duration_seconds'] is None, row['duration_seconds'] or 0, row['host'], row['category']))
    preview_count = min(6, len(rows))
    rows[preview_count:] = sorted(rows[preview_count:], key=lambda row: (row['host'], row['category']))
    parts = []
    if saved and clock_text(saved.get('actual_start')) != '资料不足':
        parts.append('本次日志时间范围（北京时间）：' + clock_text(saved['actual_start']) + ' 至 ' + clock_text(saved.get('actual_end')))
    shortest = saved.get('shortest') or {}
    if shortest:
        parts.append(f"覆盖最短：{shortest.get('object') or '主机资料不足'} / {shortest.get('category') or '日志'}，"
                     + duration_text(shortest.get('duration_seconds')))
    direct, vcenter = saved.get('direct_host_count'), saved.get('vcenter_host_count')
    if isinstance(direct, int) and isinstance(vcenter, int):
        routes = f'直连 {direct} 台，经 vCenter {vcenter} 台'
        reasons = saved.get('fallback_reason_counts') or {}
        if vcenter and reasons:
            routes += '（' + '；'.join(f'{reason}：{count}台' for reason, count in reasons.items()) + '）'
        if saved.get('midstream_fallback_host_count'):
            routes += f"，其中中途回退 {saved['midstream_fallback_host_count']} 台"
        if saved.get('not_attempted_host_count'):
            routes += f"，未尝试 {saved['not_attempted_host_count']} 台"
        parts.append(routes)
    missing = sum(not row['complete'] for row in rows)
    if missing:
        parts.append(f'{missing} 条主机日志读取资料不足')
    for row in rows:
        row.pop('duration_seconds')
    return {'summary': '；'.join(parts) + '。' if parts else '日志周期资料不足。',
            'rows': rows, 'preview_count': preview_count, 'missing_count': missing}
