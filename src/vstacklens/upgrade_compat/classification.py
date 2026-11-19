"""Exclusive report classifications derived from saved compatibility evidence."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass, replace
import re


LABELS = {'A': '需处理', 'C': '需核对', 'O': '符合', 'N': '资料不足', 'X': '不参与判断'}
PASSING = {'CERTIFIED', 'CERTIFIED_NO_FIRMWARE_REQUIREMENT', 'DRIVER_VERSION_NOT_LATEST'}


@dataclass(frozen=True)
class DeviceClassification:
    code: str
    reason: str
    note: str
    vsan_note: str = ''


def _disk(device, enabled):
    if enabled is False:
        return DeviceClassification('X', 'disk_non_vsan', '磁盘不做驱动检查；所在主机未启用 vSAN')
    if enabled is not True:
        return DeviceClassification('N', 'vsan_scope_unknown', '资料不足，无法确认该磁盘是否属于 vSAN 检查范围')
    evidence = device.get('vsan') or {}
    status, detail = evidence.get('status'), str(evidence.get('detail') or '')
    if status == 'VSAN_CERTIFIED':
        return DeviceClassification('O', 'vsan_certified', '磁盘符合目标版本的 vSAN 兼容性要求')
    if 'MODEL_NOT_MATCHED' in detail:
        return DeviceClassification('N', 'vsan_disk_nomatch', '磁盘型号未能与 vSAN 兼容性列表匹配')
    if status == 'VSAN_NOT_IN_HCL' and 'NOT_CERTIFIED' in detail:
        return DeviceClassification('C', 'vsan_combo', '未在 vSAN 兼容性列表中找到该磁盘的认证记录')
    if status in {'VSAN_MODE_MISMATCH', 'VSAN_QUEUE_DEPTH_LOW'}:
        return DeviceClassification('C', 'vsan_combo', '磁盘的 vSAN 认证组合需要核对')
    return DeviceClassification('N', 'vsan_disk_evidence', '资料不足，无法确认磁盘的 vSAN 认证组合')


def _base(device):
    match = (device.get('matches') or {}).get('vcg') or {}
    status, detail = match.get('status'), str(match.get('detail') or '')
    if status == 'DRIVER_VERSION_BELOW_MINIMUM':
        versions = match.get('certified_driver_versions') or []
        has_minimum = bool(versions) or bool(re.search(r'最低版本\s*\d', detail))
        if not device.get('driver_version') or not has_minimum:
            return DeviceClassification('N', 'driver_certification_unknown', '原记录为驱动偏低；版本或当次最低要求资料不足，暂不重新定级')
        return DeviceClassification('A', 'driver_below_min', '当前驱动低于目标版本最低认证版本')
    if status == 'AMBIGUOUS_DEVICE':
        conflict = '冲突' in detail
        if conflict:
            from vstacklens.upgrade_compat.version_evidence import driver_observations, numeric_compare
            reads = [row for row in driver_observations(device) if row.get('version') and row.get('kind') != 'installed_package']
            if not any(a['source'] != b['source'] and numeric_compare(a['version'], b['version']) in {-1, 1}
                       for a in reads for b in reads):
                note = ('缺少已加载驱动模块版本，请在对应主机查询模块版本' if not any(row.get('kind') == 'module' for row in reads)
                        else '请补齐存储适配器驱动和固件读数')
                return DeviceClassification('N', 'driver_reading_missing', note)
        return DeviceClassification('C', 'driver_conflict' if conflict else 'multi_entry',
                                    '两种采集方式的驱动读数不一致' if conflict else '对应多个认证条目，结论存在差异')
    if status in {'DRIVER_VERSION_UNLISTED', 'DRIVER_NOT_CERTIFIED'}:
        from vstacklens.upgrade_compat.version_evidence import package_evidence
        if package_evidence(device) == 'exact':
            return DeviceClassification('O', 'certified', '当前驱动数字版本符合目标版本认证要求')
        return DeviceClassification('C', 'driver_unlisted', '当前驱动版本不在目标认证版本列表中')
    if status in {'FIRMWARE_MISMATCH', 'NOT_CERTIFIED'}:
        return DeviceClassification('C', 'certification_check', '当前设备或固件组合需要按认证条目核对')
    if status in PASSING:
        from vstacklens.upgrade_compat.version_evidence import package_evidence
        coverage = package_evidence(device)
        if coverage == 'no_certified_versions':
            return DeviceClassification('N', 'driver_certification_unknown', '原判符合；认证版本明细资料不足，无法复核完整版本')
        if coverage == 'unlisted':
            return DeviceClassification('C', 'driver_unlisted', '当前驱动数字版本不在目标认证版本列表中')
        return DeviceClassification('O', 'certified', '当前驱动符合目标版本认证要求')
    if status == 'FIRMWARE_UNKNOWN':
        return DeviceClassification('N', 'fw_unmatched', '驱动原判符合；固件版本未能与认证列表比对')
    if status == 'IDENTIFIER_MISSING':
        return DeviceClassification('N', 'oob_usb', '设备标识不完整，无法比对兼容性列表')
    model = str(device.get('model') or '')
    if status in {'UNKNOWN_DEVICE', 'MODEL_NOT_MATCHED'}:
        if any(token in model for token in ('Lewisburg', 'Wellsburg')):
            return DeviceClassification('N', 'onboard_ctrl', '主板集成控制器未被兼容性列表单独收录')
        if '88SE' in model:
            return DeviceClassification('N', 'onboard_ctrl', '该控制器型号未被兼容性列表收录')
        if device.get('category') == 'nic':
            return DeviceClassification('N', 'nic_subtype', '该网卡子型号未被兼容性列表收录')
        return DeviceClassification('N', 'model_unmatched', '该型号未能与兼容性列表匹配')
    return DeviceClassification('N', 'evidence_missing', '资料不足，无法作出兼容性判断')


def classify_device(device, *, vsan_enabled=None):
    enabled = device.get('vsan_enabled') if vsan_enabled is None else vsan_enabled
    if device.get('category') in {'hdd', 'ssd', 'disk'}:
        return _disk(device, enabled)
    result = _base(device)
    if device.get('category') != 'controller' or enabled is not True:
        return result
    evidence = device.get('vsan') or {}
    status = evidence.get('status')
    not_certified = status == 'VSAN_NOT_IN_HCL' and 'NOT_CERTIFIED' in str(evidence.get('detail') or '')
    if status in {'VSAN_MODE_MISMATCH', 'VSAN_QUEUE_DEPTH_LOW'} or not_certified:
        from vstacklens.upgrade_compat.version_evidence import firmware_comparison
        if status == 'VSAN_MODE_MISMATCH' and firmware_comparison(device)['status'] == 'unknown':
            code = 'N' if result.code == 'O' else result.code
            return replace(result, code=code, vsan_note='资料不足，请查询设备固件版本')
        code = result.code if result.code == 'A' or result.reason == 'driver_reading_missing' else 'C'
        return replace(result, code=code, vsan_note='需要核对 vSAN 认证组合')
    if status in {'VSAN_CONTEXT_UNKNOWN', 'VSAN_QUEUE_DEPTH_UNKNOWN'}:
        code = 'N' if result.code == 'O' else result.code
        return replace(result, code=code, vsan_note='资料不足，无法确认 vSAN 固件或运行组合')
    return result


def classify_inventory(devices, *, vsan_hosts=None):
    devices = list(devices)
    results = []
    for device in devices:
        enabled = device.get('host') in vsan_hosts if vsan_hosts is not None else None
        results.append(asdict(classify_device(device, vsan_enabled=enabled)))
    counts = Counter(item['code'] for item in results)
    assert set(counts) <= set(LABELS)
    assert sum(counts.values()) == len(devices), '每个设备必须且只能归入一类'
    return {'counts': {code: counts[code] for code in LABELS}, 'results': results}


def normalized_server_model(model):
    return re.sub(r'\s*-\[[^\]]+\]-\s*$', '', str(model or '')).strip()
