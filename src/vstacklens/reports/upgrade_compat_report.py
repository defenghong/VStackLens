"""Compatibility entry points; the current renderer lives in reports.compatibility."""
from __future__ import annotations

from typing import Any
from vstacklens.reports.report_links import evidence_link as _link


REMEDIATIONS: dict[str, str] = {
    "DRIVER_VERSION_UNLISTED": "当前组合未命中本地认证记录，请核对官方支持范围；不依据版本大小自动放行。",
    "IDENTIFIER_MISSING": "该类别所需的设备标识未采集到。请核查 vCenter 读取权限及采集完整性后重试。",
    "UNKNOWN_DEVICE": "本地 HCL 未找到该设备。请使用设备型号、PCI 标识或 VCG 链接进行人工核对，确认后可维护型号别名表。",
    "MODEL_NOT_MATCHED": "磁盘料号未能自动匹配 HCL 的描述型名称，不等同于不兼容。请根据厂商料号核对后维护型号别名表。",
    "AMBIGUOUS_DEVICE": "该标识对应多个 HCL 候选。请逐一打开候选 VCG 链接，并以实物型号、槽位或子系统 ID 确认。",
    "FIRMWARE_UNKNOWN": "当前固件版本未采集到。请使用 esxcli 或厂商管理工具补采固件版本后复核。",
    "PLUGIN_DRIVER_INFO_MISSING": "驱动信息未采集。请核查 esxcli 访问权限及驱动模块查询结果。",
    "PLUGIN_STORE_UNAVAILABLE": "对应判据数据源尚未导入，不能给出该来源的结论。请先导入 HCL 数据。",
    "VSAN_NOT_IN_HCL": "该设备未认证用于 vSAN；基础兼容性结论仍需单独查看。",
    "VSAN_QUEUE_DEPTH_UNKNOWN": "vSAN HCL 未声明队列深度，无法自动核对该项。请查阅对应 HCL 条目并人工确认。",
    "VSAN_CONTEXT_UNKNOWN": "集群架构、磁盘布局或控制器模式未采集完整。请核查 vSAN 配置和 esxcli 采集权限。",
    "SERVER_MODEL_AMBIGUOUS": "整机型号命中多个且目标版本认证结论不一致。请按候选 VCG 条目核对实际硬件配置。",
}


def remediation_for(status: str) -> str:
    return REMEDIATIONS.get(status, "请结合认证条目、当前完整版本和现场设备资料核对。")


def render_upgrade_compat_html(payload, report_dir, **kwargs):
    from vstacklens.reports.compatibility import render_compatibility_html
    return render_compatibility_html(payload, report_dir, **kwargs)


def build_conclusion_summary(payload):
    from vstacklens.reports.compatibility import build_compatibility_view
    view = build_compatibility_view(payload)
    return {
        'blocking': [item for item in view['items'] if item['group'] == 'block'],
        'recommended': [item for item in view['items'] if item['group'] == 'action'],
        'unknown': [item for item in view['items'] if item['group'] == 'check'],
        'passed': [row for row in view['devices'] if row[6] == 'O'],
    }


def _host_readiness(servers, devices, target_release):
    """Older integrations receive the current evidence-boundary projection."""
    from vstacklens.reports.compatibility import build_compatibility_view
    view = build_compatibility_view({'metadata': {'target_release': target_release},
                                     'server_results': servers, 'device_results': devices})
    return [{**host, 'host': host['ip'], 'group': 'ready' if host['verdict'] == 'ok' else host['verdict']}
            for host in view['hosts']]
