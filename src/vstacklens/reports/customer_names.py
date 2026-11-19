"""Resolve a customer-facing name without changing recorded rule identities."""
from __future__ import annotations

from functools import lru_cache
import logging
import re

_RULE_ID = re.compile(r'VSL-[\w-]*', re.IGNORECASE)
_CHINESE = re.compile(r'[\u3400-\u9fff]')
_LOGGER = logging.getLogger(__name__)


# These names describe the saved pass outcome, independently of finding titles.
# Keep partial-read checks scoped to the observations that were actually judged.
PASSED_CHECK_NAMES = {
    'VSL-VC-001': 'vCenter 连接正常',
    'VSL-VC-002': 'vCenter 版本一般支持期限符合要求',
    'VSL-VC-004': '未发现 vCenter 红色活动告警',
    'VSL-VC-005': 'vCenter 证书有效期符合要求',
    'VSL-VC-006': 'vCenter 许可状态符合要求',
    'VSL-VC-015': 'vCenter 任务积压数量符合要求',
    'VSL-VC-016': '未发现 vCenter 黄色活动告警',
    'VSL-VC-017': 'vCenter 近期文件备份成功',
    'VSL-VC-018': '已读取的 vCenter 分区使用率符合要求',
    'VSL-VC-019': '已读取的 vCenter 自动启动服务正在运行',
    'VSL-VC-020': 'vCenter 安全令牌签名证书有效期符合要求',
    'VSL-VC-021': 'vCenter 可信根证书有效期符合要求',
    'VSL-CL-001': '集群已启用高可用',
    'VSL-CL-002': '集群已启用高可用准入控制',
    'VSL-CL-003': '集群已启用动态资源调度',
    'VSL-CL-004': '集群动态资源调度自动化级别符合要求',
    'VSL-CL-005': '集群处理器使用率符合要求',
    'VSL-CL-006': '同集群 ESXi 版本与构建号一致',
    'VSL-CL-007': '集群处理器迁移兼容模式已启用且配置一致',
    'VSL-CL-009': '集群高可用隔离响应策略符合要求',
    'VSL-CL-010': '同集群主机处理器型号一致',
    'VSL-CL-012': '集群已启用的资源调度规则符合要求',
    'VSL-CL-013': '集群主机均已退出维护模式',
    'VSL-CL-016': '集群各主机已配置实时迁移网络',
    'VSL-CL-017': '高可用心跳数据存储数量符合要求',
    'VSL-CL-018': '已核对的虚拟机部署满足资源调度规则',
    'VSL-CL-019': '集群已启用共享存储故障保护',
    'VSL-HOST-001': 'ESXi 主机连接正常',
    'VSL-HOST-002': 'ESXi 远程命令行服务已关闭',
    'VSL-HOST-003': 'ESXi 主机已配置并运行时间同步服务',
    'VSL-HOST-004': 'ESXi 主机已启用锁定模式',
    'VSL-HOST-005': 'ESXi 主机处理器使用率符合要求',
    'VSL-HOST-006': 'ESXi 主机内存使用率符合要求',
    'VSL-HOST-008': 'ESXi 主机证书有效期符合要求',
    'VSL-HOST-015': 'ESXi 主机防火墙默认入站策略符合要求',
    'VSL-HOST-016': 'ESXi 本地命令行服务已关闭',
    'VSL-HOST-019': '在用物理上联链路状态与速率符合要求',
    'VSL-HOST-020': '已读取的主机存储路径状态正常',
    'VSL-HOST-023': 'ESXi 主机许可状态符合要求',
    'VSL-HOST-024': '已读取的主机硬件部件状态正常',
    'VSL-HOST-026': '主机处理器与内存分配比例符合要求',
    'VSL-HOST-027': 'ESXi 版本一般支持期限符合要求',
    'VSL-HOST-028': 'ESXi 与 vCenter 的时间偏差符合要求',
    'VSL-HOST-029': 'ESXi 主机已配置域名服务器',
    'VSL-HOST-030': '未发现已确认的主机非计划重启',
    'VSL-DS-001': '数据存储容量使用率符合要求',
    'VSL-DS-002': '数据存储均可访问',
    'VSL-DS-003': '数据存储平均延迟符合要求',
    'VSL-DS-006': '数据存储已挂载到主机',
    'VSL-DS-007': '已读取的数据存储多路径状态正常',
    'VSL-DS-008': '数据存储活动路径数量符合要求',
    'VSL-DS-013': '数据存储精简置备超配比例符合要求',
    'VSL-DS-018': '数据存储文件系统版本符合要求',
    'VSL-DS-020': '已判定的 vSAN 健康检查均通过',
    'VSL-NET-003': '物理网卡错误计数符合要求',
    'VSL-NET-004': '同集群已比较的内核网络接口配置一致',
    'VSL-NET-016': '已核实的管理与存储网络上联满足冗余要求',
    'VSL-NET-017': '分布式交换机成员主机状态正常',
    'VSL-NET-018': '分布式交换机健康检查通过',
    'VSL-VM-001': '虚拟机快照保留时长符合要求',
    'VSL-VM-004': '虚拟机处理器就绪率符合要求',
    'VSL-VM-005': '虚拟机内存回收量符合要求',
    'VSL-VM-006': '虚拟机光驱未挂载镜像',
    'VSL-VM-007': '虚拟机快照链深度符合要求',
    'VSL-VM-009': '虚拟机磁盘持久化配置符合要求',
    'VSL-VM-010': '虚拟机处理器与内存预留符合要求',
    'VSL-VM-011': '虚拟机资源限制配置符合要求',
    'VSL-VM-012': '虚拟机处理器数量符合要求',
    'VSL-VM-013': '虚拟机内存节点亲和配置符合要求',
    'VSL-VM-015': '虚拟机硬件版本符合要求',
    'VSL-VM-016': '虚拟机已连接的网络均有效',
    'VSL-VM-017': '虚拟机清单状态正常且可访问',
    'VSL-VM-018': '未发现需关注的关机虚拟机',
    'VSL-VM-021': '虚拟机直通设备配置符合要求',
    'VSL-VM-022': '虚拟机磁盘无需合并',
    'VSL-VM-023': '已检查的虚拟机使用共享存储',
    'VSL-VM-025': '已读取的虚拟机内磁盘剩余空间符合要求',
    'VSL-SEC-002': 'vCenter 管理员权限账号数量符合要求',
    'VSL-SEC-008': 'vCenter 管理员权限继承范围符合要求',
    'VSAN-CLUSTER-HEALTH': '已读取的 vSAN 集群健康状态正常',
    'VSAN-DISK': '已读取的 vSAN 磁盘与磁盘组状态正常',
    'VSAN-OBJECT-HEALTH': '已读取的 vSAN 对象健康状态正常',
    'VSAN-OBJECT-VMDK': 'vSAN 对象与虚拟磁盘状态已核对',
    'VSAN-RESYNC': 'vSAN 数据重同步状态已核对',
    'VSAN-NETWORK': 'vSAN 存储网络接口配置已核对',
    'VSAN-CAPACITY': 'vSAN 容量使用率符合要求',
    'VSAN-POLICY': '已核对的 vSAN 存储策略均合规',
}


def _usable(value: object) -> str:
    text = str(value or '').strip()
    if text in {'VM 配置资源限制 Limit', 'VM 配置资源限制 资源限制'}:
        return '虚拟机资源配置需要优化'
    return text if text and _CHINESE.search(text) and not _RULE_ID.search(text) else ''


def _rule_title(rule_id: str, prefer_check_name: bool = False) -> str:
    # Import lazily: customer_caliber also calls this module while calculating.
    from vstacklens.reports.customer_caliber import yaml_rules
    import sys
    import threading
    widgets = sys.modules.get('PySide6.QtWidgets')
    app = widgets.QApplication.instance() if widgets is not None else None
    cache_info = getattr(yaml_rules, 'cache_info', None)
    if (app is not None and isinstance(app, widgets.QApplication)
            and threading.current_thread() is threading.main_thread()
            and callable(cache_info) and not cache_info().currsize):
        return ''  # The refresh worker warms names; GUI errors can use the safe fallback meanwhile.
    return _resolved_rule_title(rule_id,prefer_check_name)


@lru_cache(maxsize=4096)
def _resolved_rule_title(rule_id: str, prefer_check_name: bool = False) -> str:
    from vstacklens.reports.customer_caliber import yaml_rules
    definition = yaml_rules().get(rule_id, {})
    fields = definition.get('report_fields') or {}
    names = ('check_name_zh', 'title_zh') if prefer_check_name else ('title_zh', 'check_name_zh')
    return next((title for name in names if (title := _usable(fields.get(name)))), '')


@lru_cache(maxsize=4096)
def _missing(rule_id: str) -> None:
    _LOGGER.warning('No customer-facing name for rule_id=%s', rule_id or '<empty>')


def customer_issue_name(rule_id: object, stored_name: object = '', *,
                        category_title: object = '', source_rule_ids=(), prefer_check_name: bool = False) -> str:
    """Prefer a merged category, then current bundled title, then saved Chinese."""
    identifier = str(rule_id or '').strip()
    if len({str(value) for value in source_rule_ids if value}) > 1:
        category = _usable(category_title)
        if category:
            return category
    title = _rule_title(identifier, prefer_check_name) if identifier else ''
    if title:
        return title
    fallback = _usable(stored_name) or _usable(category_title)
    if not fallback:
        # A cold GUI name cache can still use the in-memory approved category.
        from vstacklens.reports.category_mapping import RULE_TO_CATEGORY, CATEGORY_DEFINITIONS
        category_id=RULE_TO_CATEGORY.get(identifier)
        if category_id:
            fallback=CATEGORY_DEFINITIONS[category_id].title_zh
    if fallback:
        return fallback
    _missing(identifier)
    return '未命名检查项'


def customer_passed_check_name(rule_id: object, stored_name: object = '') -> str:
    """Name an already-passed check without changing its saved conclusion."""
    identifier = str(rule_id or '').strip()
    if identifier in PASSED_CHECK_NAMES:
        return PASSED_CHECK_NAMES[identifier]
    text = str(stored_name or '').strip()
    if not identifier and text:
        # Older HTML callers can have a saved title without a rule identity.
        from vstacklens.reports.customer_caliber import yaml_rules
        matches = {PASSED_CHECK_NAMES[rule_id] for rule_id, definition in yaml_rules().items()
                   if rule_id in PASSED_CHECK_NAMES and text in {
                       definition.get('rule_name'),
                       (definition.get('report_fields') or {}).get('title_zh'),
                       (definition.get('report_fields') or {}).get('check_name_zh'),
                       (definition.get('report_fields') or {}).get('finding_title_zh'),
                   }}
        if len(matches) == 1:
            return matches.pop()
    plain = text.replace('vCenter', '').replace('ESXi', '').replace('vSAN', '')
    if (_usable(text) and re.search(r'正常|健康', text)
            and not re.search(r'异常|失败|未启用|不可访问|过高|过低|需关注', text)
            and not re.search(r'[A-Za-z]', plain)):
        return text
    return '其他检查通过'


def hide_rule_ids(value: object) -> str:
    """Replace embedded internal identifiers at customer text boundaries."""
    def name(match):
        identifier=match.group(0)
        parts=identifier.split('-')
        if len(parts)==3:
            parts[1]={'虚拟机':'VM','主机':'HOST','集群':'CL','网络':'NET','存储':'DS'}.get(parts[1],parts[1])
            identifier='-'.join(parts).upper()
        return customer_issue_name(identifier)
    return _RULE_ID.sub(name, str(value or ''))
