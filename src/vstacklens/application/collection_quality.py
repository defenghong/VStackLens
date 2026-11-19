"""Determine partial collection solely from existing collector observations."""
from __future__ import annotations


_STATUS_REASON = {
    'permission_denied': '读取权限不足',
    'timeout': '读取超时',
    'unavailable': '接口暂不可用或读取超时',
    'connection_error': '连接中断',
    'api_error': '接口读取失败',
    'error': '读取异常',
    'failed': '读取失败',
}


def assess_collection_quality(raw: dict) -> dict:
    """Count explicitly failed objects; a generic warning is not a failed stage."""
    objects = raw.get('objects') or []
    warnings = raw.get('collection_warnings') or []
    parts = []
    counts = {}
    for kind, label, prefix in (('HostSystem', '主机', 'host:'), ('VirtualMachine', '虚拟机', 'vm_object')):
        rows = [item for item in objects if isinstance(item, dict) and item.get('object_type') == kind]
        failed = [item for item in rows if (item.get('properties') or {}).get('collection_status') == 'failed']
        counts[kind] = {'total': len(rows), 'failed': len(failed)}
        if rows and len(failed) * 10 > len(rows):
            reasons = sorted({_STATUS_REASON.get(str(w.get('status') or ''), '接口读取失败')
                              for w in warnings if isinstance(w, dict)
                              and str(w.get('context') or '').startswith(prefix)})
            reason = '、'.join(reasons) or '接口读取失败，具体原因未记录'
            parts.append(f'{label} {len(failed)}/{len(rows)} 个未能完整采集（{reason}）')
    stages = raw.get('collection_stages') or []
    for item in stages if isinstance(stages, list) else []:
        if not isinstance(item, dict) or item.get('status') != 'failed':
            continue
        name = str(item.get('label') or item.get('stage') or '未知阶段')[:80]
        reason = _STATUS_REASON.get(str(item.get('reason_code') or ''), '具体原因未记录')
        parts.append(f'{name}阶段未能采集（{reason}）')
    if raw.get('collection_status') == 'failed':
        parts.append('采集阶段未能完成（具体原因见运行诊断）')
    return {'state': 'partial' if parts else 'complete', 'counts': counts,
            'reason': '本次巡检部分完成：' + '；'.join(parts) + '。' if parts else ''}
