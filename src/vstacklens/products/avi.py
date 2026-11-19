"""Conservative Avi inspection through a bounded, read-only transport.

Configuration, observed runtime and validation evidence are deliberately separate.
Only explicit scalar projections leave this module; controller responses and
authentication material are never returned for persistence.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import math
import re
from urllib.parse import urlsplit

from .certificates import certificate_dates
from .model import finish_module, make_check, make_source, new_module, sanitize_public
from .management_scope import (
    alarm_lifecycle_of, is_management_check, is_management_module,
    PRODUCT_SCOPE_ID, mark_management_scope, module_scope, resolve_scope, select_routes,
)
from .support_lifecycle import general_support
from .check_policy import calendar_date, disabled
from .transport import CollectionError, ReadTransport, Route


DOC = "https://developer.broadcom.com/xapis/vmware-avi-load-balancer/30.2.5/"
_COMMON_QUERY = ("fields", "page", "page_size", "sort", "include_name", "skip_default")
_METRIC_QUERY = ("metric_id", "start", "stop", "step", "limit", "pad_missing_data", "include_statistics", "detailed_header")


def _route(path, purpose, page="", query=_COMMON_QUERY):
    return Route(path, purpose, version_basis=DOC + page, query_parameters=query)


ROUTES = {
    "version": _route("/api/cluster/version", "读取 Controller 版本", query=()),
    "tenants": _route("/api/tenant", "列出账号可见租户", "tenant/"),
    "cluster_runtime": Route(
        "/api/cluster/runtime", "读取已有 Controller 集群运行状态，不执行故障切换",
        version_basis="https://knowledge.broadcom.com/external/article/454303/avi-controller-cluster-vip-reachable-but.html (30.2.x；本轮字段兼容性单独记录)",
    ),
    "system": _route("/api/systemconfiguration", "读取 DNS、NTP、管理证书绑定配置", "api/systemconfiguration/get/"),
    "alerts": _route("/api/alert", "读取原生告警，不确认、删除或清除", "api/alert/get/"),
    "certificates": _route("/api/sslkeyandcertificate", "读取证书元数据，不导出私钥或证书全文", "api/sslkeyandcertificate/get/"),
    "certificate_details": Route(
        "/api/sslkeyandcertificate/{uuid}", "读取 system 管理绑定中的单个证书对象",
        version_basis="AVI 30.2.5 vendor provider v30.2.5, commit 9ea1ce771a42a7307f0b6ca872835babc478f22f: "
        "https://github.com/vmware/terraform-provider-avi/blob/9ea1ce771a42a7307f0b6ca872835babc478f22f/avi/resource_avi_sslkeyandcertificate.go#L186-L193 ; "
        "https://github.com/vmware/terraform-provider-avi/blob/9ea1ce771a42a7307f0b6ca872835babc478f22f/avi/utils.go#L382-L424 ; "
        "pinned SDK HTTP GET: https://github.com/vmware/alb-sdk/blob/8f713de2511a27aca90addb30a719a1df46d8412/go/session/avisession.go#L1272-L1274",
        query_parameters=(),
    ),
    "local_license": Route(
        "/api/license", "读取本地授权状态和有效期",
        version_basis="https://developer.broadcom.com/xapis/vmware-avi-load-balancer/latest/api/license/get/",
        query_parameters=_COMMON_QUERY,
    ),
    "license_status": _route("/api/licensing/status", "读取原生 SaaS 授权状态", "api/licensing/status/get/"),
    "license_ledger": _route("/api/licensing/ledger/details", "读取现有授权容量台账", "api/licensing/ledger/details/get/"),
    "backup_config": _route("/api/backupconfiguration", "读取现有备份配置，不触发备份", "api/backupconfiguration/get/"),
    "schedulers": _route("/api/scheduler", "读取现有计划，不执行计划", "api/scheduler/get/"),
    "backups": _route("/api/backup", "列出现有备份记录，不下载备份", "api/backup/get/"),
    "syslog": _route("/api/alertsyslogconfig", "读取原生告警远程日志目的地配置，不发送测试消息", "alert-syslog-config/"),
    "clouds": _route("/api/cloud", "读取 Cloud 类型及对象引用，不访问对接环境", "cloud/"),
    "cloud_runtime": _route("/api/cloudruntime", "读取已有 Cloud 运行状态", "cloud-runtime/"),
    "cloud_status": _route("/api/cloud/{uuid}/status", "读取现有 Cloud 连接状态", "cloud/", query=()),
    "ses": _route("/api/serviceengine", "读取已有 Service Engine 配置", "service-engine/"),
    "se_inventory": _route("/api/serviceengine-inventory", "读取已有 SE inventory 与运行状态", "api/serviceengine-inventory/get/"),
    "se_groups": _route("/api/serviceenginegroup", "读取 SE 组配置，不重新分配或切换", "service-engine-group/"),
    "se_group_runtime": _route("/api/serviceenginegroup/{uuid}/runtime", "读取 SE 组已有运行状态", "api/serviceenginegroup/uuid/runtime/get/", query=()),
    "virtual_services": _route("/api/virtualservice", "读取 VS 配置及绑定关系，不启停业务", "api/virtualservice/get/"),
    "vs_inventory": _route("/api/virtualservice-inventory", "读取已有 VS 运行状态", "api/virtualservice-inventory/get/", query=_COMMON_QUERY + ("include",)),
    "vsvips": _route("/api/vsvip", "读取 VS 绑定的现有 VIP 配置", "vs-vip/"),
    "application_profiles": _route("/api/applicationprofile", "读取应用协议类型", "application-profile/"),
    "network_profiles": _route("/api/networkprofile", "读取传输协议类型", "network-profile/"),
    "pools": _route("/api/pool", "读取池配置及服务器成员", "pool/"),
    "pool_inventory": _route("/api/pool-inventory", "读取已有池运行与健康成员数量", "api/pool-inventory/get/", query=_COMMON_QUERY + ("include",)),
    "server_runtime": _route("/api/pool/{uuid}/runtime/server", "读取池服务器已有探测结果，不发起探测", "api/pool/uuid/runtime/server/get/", query=()),
    "health_monitors": _route("/api/healthmonitor", "读取既有健康检查配置，不额外探测", "api/healthmonitor/get/"),
    "ssl_profiles": _route("/api/sslprofile", "读取已有 TLS profile 配置", "sslprofile/"),
    "controller_metrics": _route("/api/analytics/metrics/controller/{uuid}", "读取有限时间窗口的已有 Controller 指标", "metrics/", query=_METRIC_QUERY),
    "se_metrics": _route("/api/analytics/metrics/serviceengine/{uuid}", "读取有限时间窗口的已有 SE 指标", "metrics/", query=_METRIC_QUERY),
    "vs_metrics": _route("/api/analytics/metrics/virtualservice/{uuid}", "读取有限时间窗口的已有 VS 指标，不制造流量", "metrics/", query=_METRIC_QUERY),
}


_RISK_POLICIES = {
    'AVI-A1': {'mode': 'lifecycle'}, 'AVI-A2': {'mode': 'cluster'},
    'AVI-A3': {'mode': 'resources'}, 'AVI-A4': {'mode': 'alarms'},
    'AVI-A5': {'mode': 'certificate', 'P1_days': 30, 'P2_days': 90},
    'AVI-A6': {'mode': 'license'}, 'AVI-A6-LOCAL': {'mode': 'license'}, 'AVI-A7': {'mode': 'backup'},
    'AVI-A8': {'mode': 'operations', 'level': 'P3'}, 'AVI-C1': {'mode': 'display'},
    'AVI-C2': {'mode': 'runtime', 'level': 'P2'}, 'AVI-C3': {'mode': 'display'},
    'AVI-C4': {'mode': 'virtual_service', 'level': 'P1', 'partial_level': 'P2'},
    'AVI-C5': {'mode': 'pool', 'level': 'P1', 'partial_level': 'P2', 'no_monitor_level': 'P3'},
    'AVI-C6': {'mode': 'backend', 'level': 'P2'}, 'AVI-C7': {'mode': 'display'},
    'AVI-C8': {'mode': 'tls', 'level': 'P3'}, 'AVI-C9': {'mode': 'display'},
}


def _matrix(cid, title, data, sources, basis, limitation):
    return {"id": cid, "title": title, "data": data, "source": sources,
            "version_basis": DOC, "judgement_basis": basis, "limitations": limitation,
            "verification": "unverified", "risk_policy": _RISK_POLICIES[cid]}


CHECK_MATRIX = [
    _matrix("AVI-A1", "版本与巡检租户", "版本、构建号和巡检租户", ["version"], "采用设备返回的版本。", "未返回构建号时无法确认。"),
    _matrix("AVI-A2", "集群与关键管理服务", "节点角色、原生集群状态、运行时间", ["cluster_runtime"], "原生状态，不把单节点无 HA 当作故障", "30.2.x 运行态逐字段观察；未取得关键服务即数据不足"),
    _matrix("AVI-A3", "设备内部资源", "Controller 的 CPU、内存与磁盘汇总指标", ["controller_metrics"],
            "CPU、内存达到 85% 为 P2、90% 为 P1。磁盘达到 80% 为 P3、90% 为 P2", "未取得各磁盘分区用量，请在节点资源页面核对。"),
    _matrix("AVI-A4", "原生告警", "对象、原生 level/state、时间、原因", ["alerts"], "保留设备原级别，对当前告警统一定级", "分页截断不能宣称告警总数完整"),
    _matrix("AVI-A5", "管理与业务证书", "证书有效期、使用引用、原生到期状态", ["system", "certificates"], "按采集UTC计算剩余天数：30天内P1，90天内P2", "不验证撤销服务、不主动诊断"),
    _matrix("AVI-A6", "授权与容量", "SaaS 状态、tier 及原生容量台账", ["license_status", "license_ledger"], "只判断接口明确覆盖的授权状态", "SaaS 未启用不能推断本地授权无效；缺少本地授权到期则不足"),
    dict(id="AVI-A6-LOCAL", title="本地授权", source=["local_license"],
         judgement_basis="本地授权状态和明确返回的有效期。", limitations="未返回有效期时无法确认。",
         risk_policy=_RISK_POLICIES["AVI-A6-LOCAL"]),
    _matrix("AVI-A7", "备份", "配置、启用计划、既有备份时间", ["backup_config", "schedulers", "backups"], "配置、计划、既有记录分别表达", "backup 对象无结果字段；存在备份不证明成功或恢复已验证"),
    _matrix("AVI-A8", "DNS、NTP 与远程日志", "配置的目的地", ["system", "syslog"], "配置存在只表示已配置", "未主动测试可达性、同步或日志送达；syslog 来源只覆盖告警日志配置"),
    _matrix("AVI-C1", "Cloud 与租户", "Cloud 类型、连接状态、显式租户", ["clouds", "cloud_runtime", "cloud_status"], "配置与原生连接状态分别保存", "只读 Controller，不连接 Cloud 对接环境"),
    _matrix("AVI-C2", "Service Engine", "SE 配置、所属组、已有运行状态及资源采样", ["ses", "se_inventory", "se_metrics"], "按原生运行状态，缺运行态即不足", "空 SE 只验证未部署，不能验收 SE 异常识别；内部磁盘仅有原生disk1指标"),
    _matrix("AVI-C3", "SE 组与冗余", "HA 配置、配置关联成员、运行态", ["se_groups", "se_group_runtime"], "HA 配置不证明冗余可用", "无业务基线不判断冗余数量，不切换"),
    _matrix("AVI-C4", "虚拟服务", "入口、端口、协议、启停及对象关系、运行状态", ["virtual_services", "vs_inventory", "vsvips", "application_profiles", "network_profiles"], "手动停用与运行异常分别表达", "配置存在不证明服务实际可用；空业务待真实验收"),
    _matrix("AVI-C5", "后端池", "成员数、启用数、健康数及算法", ["pools", "pool_inventory"], "原生健康数；算法无统一好坏阈值", "缺少 runtime 不能用配置服务器数代替健康数"),
    _matrix("AVI-C6", "后端服务器", "每个配置成员的启停和已有健康结果", ["pools", "server_runtime"], "手动停用、原生 DOWN 与缺数据分开", "Controller 已有结果，不额外探测；多 SE 结果冲突保留"),
    _matrix("AVI-C7", "健康检查", "类型、端口、HTTP 路径、期望、间隔及超时", ["health_monitors", "server_runtime"], "展示配置及已有探测结果，不制定统一间隔", "successful_checks/failed_checks 是配置次数，不冒充探测成功/失败次数"),
    _matrix("AVI-C8", "业务证书与 TLS", "VS 的证书/SSL profile 引用及域名", ["virtual_services", "certificates", "ssl_profiles"], "到期问题复用证书事实，TLS 配置供复核", "不主动握手业务入口；未确认域名不判断覆盖正确"),
    _matrix("AVI-C9", "既有业务指标", "连接、吞吐、响应时间及错误指标", ["vs_metrics"], "原生单位及实际窗口，保留缺点", "无真实 VS 及业务采样无法验收指标异常识别"),
]


def management_check_matrix():
    """The public collector's matrix is selected before any connection."""
    rows = []
    for row in CHECK_MATRIX:
        if not is_management_check("avi", row["id"]):
            continue
        item = dict(row)
        if row["id"] == "AVI-C1":
            item.update(title="Cloud 登记", data="所选租户现有 Cloud UUID/name/vtype 配置，不读取连接运行态", source=["clouds"],
                        judgement_basis="只陈述 Cloud 登记类型及所选租户，不据配置判断连接可用。",
                        limitations="不读取 Cloud 运行态，不直接访问 vCenter 或其他对接环境。")
        elif row["id"] == "AVI-A5":
            item.update(title="管理绑定证书", source=["system"] + (["certificate_details"] if "certificate_details" in ROUTES else []),
                        limitations="仅管理绑定对象；单项读取来源未核实或失败时不回退全证书目录。")
        rows.append(item)
    return rows

_FIELDS = {
    "tenants": "uuid,name,local",
    "system": "uuid,dns_configuration,ntp_configuration,portal_configuration,secure_channel_configuration,default_license_tier",
    "alerts": "uuid,name,obj_uuid,obj_name,level,state,summary,reason,timestamp,events",
    "local_license": "licenses,valid_until,expired,license_name,license_tier,license_type,policy",
    "certificates": "uuid,name,tenant_ref,type,status,certificate",
    "certificate_details": "uuid,name,tenant_ref,type,status,certificate",
    "license_status": "uuid,saas_status,service_update,tenant_uuid",
    "license_ledger": "uuid,tier_usages,se_infos,escrow_infos",
    "backup_config": "uuid,name,save_local,upload_to_remote_host,upload_to_s3,maximum_backups_stored",
    "schedulers": "uuid,name,enabled,backup_config_ref,scheduler_action,frequency,frequency_unit,start_date_time,end_date_time,run_mode",
    "backups": "uuid,timestamp,backup_config_ref,scheduler_ref",
    "syslog": "uuid,name,syslog_servers",
    "clouds": "uuid,name,vtype,tenant_ref,se_group_template_ref",
    "cloud_runtime": "uuid,name,cloud_ref,state,reason",
    "ses": "uuid,name,tenant_ref,cloud_ref,se_group_ref,enable_state,vcpus,memory,resources,vnics",
    "se_inventory": "uuid,config,runtime",
    "se_groups": "uuid,name,tenant_ref,cloud_ref,ha_mode,min_scaleout_per_vs,max_scaleout_per_vs,buffer_se,max_se",
    "virtual_services": "uuid,name,tenant_ref,cloud_ref,enabled,services,vip,vsvip_ref,se_group_ref,pool_ref,pool_group_ref,ssl_key_and_certificate_refs,ssl_profile_ref,vh_domain_name,type,application_profile_ref,network_profile_ref",
    "vs_inventory": "uuid,config,runtime,pools",
    "vsvips": "uuid,name,vip,dns_info",
    "application_profiles": "uuid,name,type",
    "network_profiles": "uuid,name,profile",
    "pools": "uuid,name,tenant_ref,cloud_ref,enabled,servers,lb_algorithm,health_monitor_refs,default_server_port,ssl_profile_ref",
    "pool_inventory": "uuid,config,runtime",
    "health_monitors": "uuid,name,type,monitor_port,send_interval,receive_timeout,successful_checks,failed_checks,http_monitor,https_monitor",
    "ssl_profiles": "uuid,name,type,accepted_versions,accepted_ciphers,cipher_enums,enable_ssl_session_reuse",
}

# The 30.2.5 laboratory returns these code-owned resources as singletons,
# although the public API pages also show collection envelopes. Never apply
# this compatibility rule to an arbitrary list or to an error dictionary.
_SINGLETON_KEYS = {
    "local_license": {"licenses", "valid_until", "expired", "license_type"},
    "system": {"uuid", "dns_configuration", "ntp_configuration", "portal_configuration", "secure_channel_configuration", "default_license_tier"},
    "license_status": {"uuid", "saas_status", "service_update", "tenant_uuid"},
    "license_ledger": {"uuid", "tier_usages", "se_infos", "escrow_infos"},
}


def _dict(value):
    return value if isinstance(value, dict) else {}


def _rows(value):
    if isinstance(value, list):
        return [x for x in value if isinstance(x, dict)]
    if isinstance(value, dict):
        if isinstance(value.get("results"), list):
            return _rows(value["results"])
        return [value]
    return []


def _scalar(value):
    if isinstance(value, (str, bool, int)):
        return value[:2048] if isinstance(value, str) else value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return None


def _pick(value, fields):
    value = _dict(value)
    return {key: _scalar(value[key]) for key in fields if key in value and _scalar(value[key]) is not None}


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def _ip(value):
    if isinstance(value, str):
        return value[:128]
    value = _dict(value)
    return _scalar(value.get("addr")) or _ip(value.get("ip_addr")) if value else None


def _utc(value):
    if isinstance(value, (float, int)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(value, timezone.utc)
        except (ValueError, OverflowError, OSError):
            return None
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
        except ValueError:
            return None
    return None


def _identity(value):
    value = _dict(value)
    nested = _dict(value.get("config"))
    raw = value.get("uuid") or nested.get("uuid")
    return raw if isinstance(raw, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", raw) else ""


def _name(value):
    return _scalar(_dict(value).get("name")) or _scalar(_dict(_dict(value).get("config")).get("name")) or _identity(value)


def _oper(value):
    """Project explicit native state; never derive runtime from configuration."""
    value = _dict(value)
    operation = _dict(value.get("oper_status"))
    result = _pick(operation, ("state", "reason_code", "reason_code_string"))
    if isinstance(operation.get("reason"), list):
        result["reason"] = [_scalar(x) for x in operation["reason"][:20] if isinstance(x, str)]
    changed = _dict(operation.get("last_changed_time"))
    if changed:
        result["last_changed_time"] = _pick(changed, ("secs", "usecs"))
    return result


def _oper_result(operation, enabled=None):
    if enabled is False:
        return "not_applicable", "对象已手动停用。"
    state = str(_dict(operation).get("state", "")).upper()
    if state in {"OPER_UP", "UP", "CONNECTED", "CLOUD_STATE_PLACEMENT_READY"}:
        return "normal", "设备显示当前运行正常。"
    if state in {"OPER_DOWN", "DOWN", "DISCONNECTED", "FAILED", "OPER_FAILED"}:
        return "abnormal", "设备显示运行异常，请在运行状态页面核对原因。"
    return "insufficient_data", "未取得运行状态，请在运行状态页面核对。"


class _Collection:
    def __init__(self, target, credential, transport, *, product_scope=False):
        self.target, self.credential, self.transport = target, credential, transport
        self.product_scope = product_scope
        self.api_version = ""
        self.module = new_module(target)
        self.verification = getattr(transport, "verification_level", "live_observed")
        if self.verification not in {"live_observed", "offline_replay", "artificial_sample"}:
            self.verification = "unverified"
        self.module["verification_level"] = self.verification
        self.module["inventory"] = []
        self.module["native_alerts"] = []
        self.secrets = tuple(x for x in (credential.password, *getattr(transport, "secret_values", ())) if x)
        self.collections = {}
        self.object_collections = {}
        self.cache = {}
        self.observations = {}
        self.scope = {"selected_tenant": credential.tenant or "admin", "visible_tenants": [], "checked_tenants": [credential.tenant or "admin"]}

    def public(self, value):
        return sanitize_public(value, secrets=tuple(set(self.secrets) | set(getattr(self.transport, "secret_values", ())) | set(getattr(self.credential, "secret_values", ()))))

    def source(self, key, fields=(), *, object_id=""):
        route = ROUTES[key]
        if key == "clouds" and module_scope(self.module) is not None:
            fields = ("uuid", "name", "vtype", "tenant_ref")
        source = make_source(route.path, version_basis=route.version_basis, fields=fields,
                             note=f"租户：{self.scope['selected_tenant']}")
        observations = self.observations.get(key, [])
        if object_id and any(o.get("object_id") for o in observations):
            observations = [o for o in observations if o.get("object_id") == object_id or object_id.startswith(str(o.get("object_id")) + ":")]
        source["attempted"] = bool(observations)
        source["observations"] = observations
        source["collected_at"] = observations[-1]["collected_at"] if observations else None
        if not observations:
            source["note"] += "；本次未请求或未取得取数记录，此处为候选来源"
        return source

    def error(self, exc, key):
        details = exc.as_dict() if isinstance(exc, CollectionError) else {
            "kind": "invalid_response", "stage": "analysis", "reason": "响应结构无法安全解释", "type": type(exc).__name__}
        details = dict(details, source=ROUTES[key].path)
        self.module["errors"].append(self.public(details))
        return details

    def get(self, key, *, uuid=None, query=None):
        cache_key = (key, uuid)
        if cache_key in self.cache:
            return self.cache[cache_key]
        try:
            self.transport.check_cancelled()
            observed = make_source(ROUTES[key].path.replace("{uuid}", uuid or "{uuid}"), version_basis=ROUTES[key].version_basis)
            observed["object_id"] = uuid or ""
            observed["query"] = query or {}
            if key != "version" and self.api_version:
                observed["api_version"] = self.api_version
            self.observations.setdefault(key, []).append(observed)
            result = self.transport.get(key, path_params={"uuid": uuid} if uuid else None, query=query)
            self.cache[cache_key] = result
            self.object_collections[cache_key] = {"complete": True, "errors": []}
            self.collections.setdefault(key, {"complete": True, "errors": []})
            return result
        except CollectionError as exc:
            state = {"complete": False, "errors": [self.error(exc, key)]}
            self.object_collections[cache_key] = state
            prior = self.collections.get(key, {}).get("errors", [])
            self.collections[key] = {"complete": False, "errors": prior + state["errors"]}
            self.cache[cache_key] = None
            return None

    def listed(self, key, *, query=None):
        if key in self.cache:
            return self.cache[key]
        if key in _SINGLETON_KEYS:
            params = {"fields": _FIELDS[key]}
            params.update(query or {})
            raw = self.get(key, query=params)
            if raw is None:
                self.cache[key] = []
                return []
            try:
                if not isinstance(raw, dict):
                    raise CollectionError("invalid_response", "已核实单例读取返回了非对象结构")
                if "results" in raw:
                    items = raw["results"]
                    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
                        raise CollectionError("invalid_response", "已核实单例的兼容列表结构无效")
                    if raw.get("next") or raw.get("count", len(items)) != len(items):
                        raise CollectionError("invalid_response", "单例兼容响应包含不完整列表，不能视作完整单例")
                elif set(raw) & _SINGLETON_KEYS[key] and not set(raw) & {"error", "error_message", "error_code", "errors"}:
                    items = [raw]
                else:
                    raise CollectionError("invalid_response", "单例未返回已核实字段，不能将任意字典当作有效数据")
                self.cache[key] = items
                return items
            except CollectionError as exc:
                self.collections[key] = {"complete": False, "errors": [self.error(exc, key)]}
                self.cache[key] = []
                return []
        params = {"page_size": 50, "page": 1}
        if key in {"vs_inventory", "pool_inventory"}:
            params["include"] = "config,runtime"
        elif key in _FIELDS:
            params["fields"] = _FIELDS[key]
        params.update(query or {})
        try:
            self.transport.check_cancelled()
            observed = make_source(ROUTES[key].path, version_basis=ROUTES[key].version_basis)
            observed["query"] = params
            if self.api_version:
                observed["api_version"] = self.api_version
            self.observations[key] = [observed]
            result = self.transport.list_pages(key, kind="avi", query=params)
            if result.get("sources"):
                self.observations[key] = [{**_pick(s, ("path", "method", "collected_at", "version_basis", "page")), "api_version": self.api_version} for s in _rows(result["sources"])]
            items = result.get("items")
            if not isinstance(items, list) or any(not isinstance(x, dict) for x in items):
                raise CollectionError("invalid_response", "列表响应缺少对象数组")
            self.collections[key] = {"complete": result.get("complete") is True, "errors": result.get("errors", [])}
            for error in result.get("errors", []):
                self.module["errors"].append(self.public(dict(error, source=ROUTES[key].path)))
            self.cache[key] = items
            return items
        except CollectionError as exc:
            self.collections[key] = {"complete": False, "errors": [self.error(exc, key)]}
            self.cache[key] = []
            return []

    def check(self, cid, title, status, values, keys, *, summary="", limitations=(), object_id="", object_name="", judgement="PROGRAM", basis="", native_severity="", recommendation="", missing_fields=()):
        def state_for(key):
            if object_id and "{uuid}" in ROUTES[key].path:
                matches = [state for (source_key, uuid), state in self.object_collections.items()
                           if source_key == key and uuid and (uuid == object_id or object_id.startswith(uuid + ":"))]
                if matches:
                    return {"complete": all(s["complete"] for s in matches), "errors": [e for s in matches for e in s["errors"]]}
            return self.collections.get(key, {"complete": False, "errors": []})

        states = [state_for(key) for key in keys]
        complete = bool(keys) and all(state["complete"] for state in states)
        errors = [error for state in states for error in state.get("errors", [])]
        if not complete and status in {"normal", "not_deployed", "not_applicable", "insufficient_data"}:
            kinds = {error.get("kind") for error in errors if isinstance(error, dict)}
            status = ("cancelled" if "cancelled" in kinds else "permission_denied" if "permission" in kinds else
                      "insufficient_data" if kinds <= {"unsupported"} else "collection_failed" if kinds - {"budget"} else "insufficient_data")
        if not complete and not values:
            kinds = {error.get("kind") for error in errors if isinstance(error, dict)}
            if kinds:
                status = "cancelled" if "cancelled" in kinds else "permission_denied" if "permission" in kinds else "insufficient_data" if kinds <= {"unsupported"} else "collection_failed" if kinds - {"budget"} else "insufficient_data"
        if status == "insufficient_data" and errors and all(error.get("kind") == "unsupported" for error in errors):
            summary = "当前设备没有提供此项所需的接口，无法完成检查。"
        sources = [{**self.source(key, _FIELDS.get(key, "").split(","), object_id=object_id),
                    "read_completeness": "complete" if state["complete"] else "partial"} for key, state in zip(keys, states)]
        if missing_fields:
            # Endpoint/page completion and the required evidence for a check
            # are different facts. Missing evidence is not a new API failure.
            values = {**values, "missing_required_fields": list(missing_fields)}
        from .customer_text import check_advice, check_basis
        check = make_check(cid, title, status, values=self.public(values), summary=summary,
                           sources=sources,
                           judgement=judgement, basis=check_basis("avi", cid), limitations=list(limitations),
                           object_id=object_id, object_name=object_name, native_severity=native_severity,
                           verification=self.verification, completeness="complete" if complete and not missing_fields else "partial",
                           recommendation=recommendation or check_advice("avi", cid))
        from .check_policy import assess_check
        policy = _RISK_POLICIES.get(cid.split(':')[0], {'mode': 'display'})
        if cid == 'AVI-A2:services':
            policy = {'mode': 'services', 'level': 'P2'}
        if cid.startswith('AVI-C2:') and cid.endswith(':resources'):
            policy = {'mode': 'display'}
        self.module["checks"].append(self.public(assess_check(check, {'risk_policy': policy}, self.module)))

    def ref(self, value, kinds):
        if not isinstance(value, str) or len(value) > 2048:
            return None
        try:
            parts = urlsplit(value)
            if parts.username or parts.password or parts.query:
                return None
            if parts.scheme or parts.netloc:
                if parts.scheme != "https" or parts.hostname != self.target.host or (parts.port or 443) != self.target.port:
                    return None
            match = re.fullmatch(r"/?api/([a-z-]+)/([A-Za-z0-9_-]{1,128})", parts.path)
            if not match or match.group(1) not in kinds:
                return None
            return {"type": match.group(1), "uuid": match.group(2)}
        except ValueError:
            return None

    def refs(self, values, kinds):
        return [ref for value in values[:200] if (ref := self.ref(value, kinds))] if isinstance(values, list) else []

    def inventory(self, kind, obj, values):
        entry = {"product": "avi", "object_type": kind, "object_id": _identity(obj),
                 "object_name": _name(obj), "tenant": self.scope["selected_tenant"], "values": values}
        self.module["inventory"].append(self.public(entry))


def _version_and_scope(ctx):
    version = _dict(ctx.get("version"))
    candidate = version.get("Version") or version.get("version")
    if isinstance(candidate, dict):
        version = candidate
        candidate = version.get("Version") or version.get("version")
    ctx.module["version"] = _scalar(candidate) or ""
    ctx.module["build"] = _scalar(version.get("build") or version.get("build_number") or version.get("Build")) or ""
    match = re.match(r"^(\d{1,3}\.\d{1,3}\.\d{1,3})(?:[. -]|$)", ctx.module["version"])
    if match:
        ctx.api_version = match.group(1)
        set_version = getattr(ctx.transport, "set_avi_version", None)
        if set_version:
            set_version(ctx.api_version)
    if any(error.get("kind") == "authentication" for error in ctx.collections.get("version", {}).get("errors", [])):
        ctx.check("AVI-LOGIN", "Controller 接口认证", "collection_failed", {}, ["version"],
                  summary="Controller 未接受 API 会话。请核对账号授权和登录状态。")
        return False
    tenants = ctx.listed("tenants")
    ctx.scope["visible_tenants"] = [_pick(t, ("uuid", "name", "local")) for t in tenants]
    ctx.module.setdefault("coverage", {})["tenant_scope"] = ctx.scope
    selected = ctx.scope["selected_tenant"]
    selected_match = next((t for t in tenants if selected in {t.get("name"), t.get("uuid")}), None)
    ctx.module["target_identity"] = dict(ctx.module.get("target_identity") or {}, tenant_uuid=_identity(selected_match) if selected_match else "", selected_tenant=selected)
    if any(selected not in {t.get("name"), t.get("uuid")} for t in tenants):
        ctx.module["limitations"].append("仅采集显式选择的租户；其他可见租户未纳入本次检查。")
    status = "normal" if ctx.module["version"] and ctx.module["build"] else "insufficient_data"
    ctx.check("AVI-A1", "版本与巡检租户", status,
              {"version": ctx.module["version"], "build": ctx.module["build"], "selected_tenant": selected,
               "general_support": general_support("avi", ctx.api_version)}, ["version"],
              summary="已读取设备版本与构建号。" if status == "normal" else "设备未返回完整的版本或构建号。")
    return True


def _service_records(raw):
    services = []
    for service in _rows(_dict(raw).get("service_states"))[:2000]:
        record = _pick(service, ("name", "state"))
        record["roles"] = [_scalar(r) for r in service.get("roles", [])[:20] if isinstance(r, str)] if isinstance(service.get("roles"), list) else []
        record["cluster_nodes"] = [{"name": _scalar(n.get("name")), "ip": _ip(n.get("ip"))} for n in _rows(service.get("cluster_nodes"))[:20]]
        record["detailed_state"] = [_pick(d, ("name", "node_name", "state", "status", "reason", "reason_code")) for d in _rows(service.get("detailed_state"))[:50]]
        record["criticality"] = "unknown"
        services.append(record)
    return services


def _cluster_and_resources(ctx):
    raw = _dict(ctx.get("cluster_runtime"))
    info = _dict(raw.get("node_info"))
    nodes = [_pick(n, ("uuid", "name", "role", "state", "up_since")) for n in _rows(raw.get("node_states"))]
    cluster = _pick(raw.get("cluster_state"), ("state", "up_since", "progress"))
    state = str(cluster.get("state", "")).upper()
    bad_nodes = [n for n in nodes if n.get("state") in {"CLUSTER_INACTIVE", "CLUSTER_FAILED", "CLUSTER_UNREACHABLE", "CLUSTER_DOWN"}]
    status = "abnormal" if bad_nodes or state in {"CLUSTER_DOWN", "CLUSTER_FAILED"} else "normal" if state in {"CLUSTER_UP_NO_HA", "CLUSTER_UP_HA_ACTIVE", "CLUSTER_UP"} and nodes else "insufficient_data"
    ctx.module["target_identity"].update(_pick(info, ("uuid", "cluster_uuid")))
    if isinstance(info.get("cluster_uuid"), str) and info["cluster_uuid"]:
        ctx.module.setdefault("coverage", {})["device_cluster_id"] = info["cluster_uuid"]
    ctx.check("AVI-A2", "集群运行状态", status,
              {"cluster": cluster, "nodes": nodes, "nodes_count": _number(raw.get("nodes_count")), "critical_services": None}, ["cluster_runtime"],
              summary="已读取管理集群及节点的运行情况，各项管理服务另列。",
              limitations=["当前为单节点时，不具备管理节点故障接管能力。", "部分部署方式尚待现场验收。", "部分关键管理服务的运行情况未取得，请在管理服务页面核对。"],
              judgement="NATIVE", basis="按设备提供的管理集群状态判断。")
    services = _service_records(raw)
    nonactive = [s for s in services if s.get("state") not in {"CLUSTER_ACTIVE", "SERVICE_UP", "UP", "RUNNING"}]
    native_states = {str(s.get("state") or "未返回") for s in services}
    missing_service_fields = ["critical_service_role_applicability"]
    if not services:
        missing_service_fields.append("service_states")
    elif any(not s.get("name") or not s.get("state") for s in services):
        missing_service_fields.append("service_states.name_or_state")
    ctx.check("AVI-A2:services", "管理服务状态与覆盖", "attention" if nonactive else "insufficient_data",
              {"services": services or None, "reported_count": len(services), "native_state_counts": {state: sum(str(s.get("state") or "未返回") == state for s in services) for state in native_states},
               "nonactive_reported_services": nonactive, "critical_service_scope_confirmed": False}, ["cluster_runtime"],
              summary="已读取管理服务列表，哪些服务需要运行尚待核对。" if services else "未取得各项管理服务的运行情况，请在管理服务页面核对。",
              limitations=["可选服务是否需要运行，请结合当前部署方式核对。", "服务列表未涵盖所有系统进程。"],
              judgement="NATIVE", basis="分别核对管理集群和各项管理服务。",
              missing_fields=missing_service_fields)
    for node in nodes:
        ctx.inventory("controller_node", node, node)
    ids = [_identity(n) for n in nodes if _identity(n)] or ([_identity(info)] if _identity(info) else [])
    observed = []
    window = _metric_window()
    for uuid in ids[:3]:
        query = dict(window, metric_id="controller_stats.avg_cpu_usage,controller_stats.avg_mem_usage,controller_stats.avg_disk_usage")
        raw_metrics = ctx.get("controller_metrics", uuid=uuid, query=query)
        observed.extend(_metric_rows(raw_metrics, uuid, query))
    evidence = [_metric_evidence(value) for cache_key, value in ctx.cache.items() if isinstance(cache_key, tuple) and cache_key[0] == "controller_metrics"]
    has_samples = any(metric.get("returned_sample_count", 0) > 0 for metric in observed)
    ctx.check("AVI-A3", "设备内部资源", "insufficient_data", {"metrics": observed, "partitions": None, "requested_window": window, "metric_response_evidence": evidence}, ["controller_metrics"],
              summary="已读取部分节点资源使用情况，各磁盘分区和长期负载情况尚待核对。" if has_samples else "未取得节点资源使用率，请在节点资源页面核对 CPU、内存和磁盘用量。",
              limitations=["未取得各磁盘分区用量，请在节点资源页面核对。", "使用最近一次有效读数判断。"], basis="CPU、内存达到 85% 为 P2、90% 为 P1。磁盘达到 80% 为 P3、90% 为 P2。",
              missing_fields=["internal_disk_partitions"] + ([] if has_samples else ["controller_resource_samples"]))


def _alarms(ctx):
    alerts = ctx.listed("alerts")
    for alert in alerts:
        record = _pick(alert, ("uuid", "name", "obj_uuid", "obj_name", "level", "state", "summary", "reason", "timestamp", "description", "display_name", "event_type_display_name"))
        record["lifecycle"] = alarm_lifecycle_of("avi", alert)
        if record["lifecycle"] == "cleared":
            continue
        event_ids = list(dict.fromkeys(
            event["event_id"] for event in _rows(alert.get("events"))
            if isinstance(event.get("event_id"), str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", event["event_id"])
        ))
        if event_ids:
            record["events"] = [{"event_id": event_id} for event_id in event_ids]
            if len(event_ids) == 1:
                record["event_id"] = event_ids[0]
        record["collected_at"] = ctx.source("alerts").get("collected_at")
        ctx.module["native_alerts"].append(ctx.public(record))
    active = [a for a in ctx.module["native_alerts"] if a["lifecycle"] == "active"]
    unknown = [a for a in ctx.module["native_alerts"] if a["lifecycle"] in {"unknown", "dismissed"}]
    counts = {}
    for alert in active:
        level = alert.get("level", "未返回等级")
        counts[level] = counts.get(level, 0) + 1
    ctx.check("AVI-A4", "原生告警", "insufficient_data" if unknown else "attention" if active else "normal",
              {"collected_count": len(alerts), "active_count_in_collected": len(active), "cleared_count_in_collected": len(alerts) - len(ctx.module["native_alerts"]), "active_by_native_level": counts, "unknown_state_count": len(unknown)}, ["alerts"],
              summary="显示尚未解决或状态待核对的设备告警。", judgement="NATIVE", basis="采用设备记录的告警状态和严重程度。")


def _certificate_check(ctx, systems, *, certificate_rows=None, source_key="certificates"):
    bindings = []
    for system in systems:
        for location in ("portal_configuration", "secure_channel_configuration"):
            bindings.extend({"location": location, "certificate": ref} for ref in ctx.refs(_dict(system.get(location)).get("sslkeyandcertificate_refs"), {"sslkeyandcertificate"}))
    certificates = ctx.listed("certificates") if certificate_rows is None else certificate_rows
    now = datetime.now(timezone.utc)
    for certificate in certificates:
        native = _dict(certificate.get("certificate"))
        values = _pick(certificate, ("uuid", "name", "type", "status"))
        values["metadata"] = _pick(native, ("not_before", "not_after", "days_until_expire", "expiry_status", "fingerprint", "self_signed", "chain_verified", "signature_algorithm"))
        values["subject_common_name"] = _scalar(_dict(native.get("subject")).get("common_name"))
        values["subject_alt_names"] = [_scalar(s) for s in native.get("subject_alt_names", [])[:100] if isinstance(s, str)] if isinstance(native.get("subject_alt_names"), list) else []
        values["management_bindings"] = [b["location"] for b in bindings if b["certificate"]["uuid"] == _identity(certificate)]
        x509 = {}
        if native.get("certificate"):
            try:
                x509 = certificate_dates(native["certificate"])
            except (ValueError, TypeError, IndexError, UnicodeError):
                pass
        values["x509_validity"] = x509
        expires = _utc(x509.get("expires_at")) or _utc(native.get("not_after"))
        starts = _utc(x509.get("valid_from")) or _utc(native.get("not_before"))
        native_expiry = str(native.get("expiry_status", "")).upper()
        has_unzoned_dates = any(isinstance(native.get(field), str) and native.get(field) and _utc(native[field]) is None for field in ("not_before", "not_after"))
        values["date_interpretation"] = {"timezone": "unknown" if has_unzoned_dates else "explicit_or_not_returned",
                                         "independent_utc_validity_check": bool(expires),
                                         "utc_evidence_source": "x509_der_validity" if x509 else "native_explicit_timezone" if expires else None,
                                         "days_until_expire_semantics": "原生字段语义未核实为剩余有效天数；不用于倒计时，不覆盖日期字符串。"}
        values["evidence_differences"] = []
        if x509:
            values["x509_remaining_days"] = math.floor((expires-now).total_seconds() / 86400)
            for native_field, x509_field in (("not_before", "valid_from"), ("not_after", "expires_at")):
                try:
                    native_date = datetime.fromisoformat(str(native.get(native_field, "")).replace("Z", "+00:00"))
                except ValueError:
                    continue
                actual_date = _utc(x509.get(x509_field))
                # An unzoned native string is compared only as calendar text;
                # it is never silently assigned UTC or used to overrule DER.
                calendar_differs = native_date.replace(tzinfo=None) != actual_date.replace(tzinfo=None)
                instant_differs = native_date.tzinfo is not None and native_date.astimezone(timezone.utc) != actual_date
                if instant_differs or native_date.tzinfo is None and calendar_differs:
                    values["evidence_differences"].append({"field": native_field, "native_value": native.get(native_field), "x509_utc_value": x509[x509_field],
                                                          "comparison": "明确时区的时间不同" if native_date.tzinfo else "日历字段不同；原生时区未知，不将其直接作为同一时区比较"})
            if _number(native.get("days_until_expire")) is not None and native["days_until_expire"] != values["x509_remaining_days"]:
                values["evidence_differences"].append({"field": "days_until_expire", "native_value": native["days_until_expire"], "x509_remaining_days": values["x509_remaining_days"],
                                                      "comparison": "原生字段语义未核实；保留数值差异供核查，不据此判定错误"})
        if native_expiry == "SSL_CERTIFICATE_GOOD" and ((expires and expires <= now) or (starts and starts > now)):
            values["evidence_differences"].append({"field": "expiry_status", "native_value": native_expiry,
                                                  "utc_date_evidence": "expired" if expires and expires <= now else "not_yet_valid"})
        if (expires and expires <= now) or native_expiry == "SSL_CERTIFICATE_EXPIRED":
            status, summary = "abnormal", "证书已到期。"
        elif starts and starts > now:
            status, summary = "abnormal", "证书尚未进入有效期。"
        elif certificate.get("status") == "SSL_CERTIFICATE_PENDING":
            status, summary = "attention", "证书尚在生成中，请在证书页面核对是否完成。"
        elif native_expiry == "SSL_CERTIFICATE_EXPIRY_WARNING":
            status, summary = "attention", "设备提示证书临近到期，请在证书页面核对到期日期。"
        elif expires and expires > now:
            status, summary = "normal", "本次检查时证书处于有效期内，吊销状态尚待核对。"
        elif native_expiry == "SSL_CERTIFICATE_GOOD":
            status, summary = "normal", "设备显示证书尚未到期，完整到期日期和时区仍需在证书页面核对。"
        else:
            status, summary = "insufficient_data", "未取得完整证书有效期，请在证书页面核对。"
        ctx.inventory("certificate", certificate, values)
        ctx.check("AVI-A5:" + (_identity(certificate) or str(len(ctx.module["checks"]))), "证书有效期", status, values, [source_key] + (["system"] if is_management_module(ctx.module) else []),
                  object_id=_identity(certificate), object_name=_name(certificate), summary=summary,
                  judgement="NATIVE" if not expires else "PROGRAM",
                  basis="按证书有效期判断，设备提供的到期状态另存于详细资料。", limitations=["证书吊销状态尚未核对。", "未注明时区的证书日期需在证书页面核对。"])
    if not certificates:
        ctx.check("AVI-A5", "管理绑定证书" if is_management_module(ctx.module) else "管理与业务证书", "insufficient_data", {"management_bindings": bindings, "certificate_count": 0}, ["system", source_key],
                  summary="未取得管理证书有效期，请在证书页面核对。")
    return certificates


def _management_certificates(ctx, systems):
    bindings = []
    binding_coverage = {"accepted_reference_count": 0, "rejected_reference_count": 0, "truncated_reference_count": 0, "invalid_shape_fields": []}
    for system in systems:
        for field in ("portal_configuration", "secure_channel_configuration"):
            configuration = system.get(field)
            if configuration is None:
                continue
            if not isinstance(configuration, dict):
                binding_coverage["invalid_shape_fields"].append(field)
                continue
            raw_refs = configuration.get("sslkeyandcertificate_refs")
            if raw_refs is None:
                continue
            if not isinstance(raw_refs, list):
                binding_coverage["invalid_shape_fields"].append(field + ".sslkeyandcertificate_refs")
                continue
            binding_coverage["truncated_reference_count"] += max(0, len(raw_refs) - 200)
            for raw_ref in raw_refs[:200]:
                ref = ctx.ref(raw_ref, {"sslkeyandcertificate"})
                if ref is None:
                    binding_coverage["rejected_reference_count"] += 1
                else:
                    bindings.append({"usage": field, "certificate_id": ref["uuid"]})
                    binding_coverage["accepted_reference_count"] += 1
    binding_gap = bool(binding_coverage["rejected_reference_count"] or binding_coverage["truncated_reference_count"] or binding_coverage["invalid_shape_fields"])
    ctx.management_binding_coverage_incomplete = binding_gap
    if "certificate_details" not in ROUTES:
        ctx.check("AVI-A5", "管理绑定证书", "insufficient_data", {"management_bindings": bindings, "binding_coverage": binding_coverage, "details_source_status": "source_unverified"}, ["system"],
                  summary="已读取管理接口的证书设置，尚未取得对应证书的有效期，请在证书页面核对。",
                  basis="需要核对当前管理接口实际使用的证书。",
                  missing_fields=["management_bound_certificate_metadata"], limitations=["管理接口所用证书的有效期尚未取得。"])
        return []
    rows = []
    expected_ids = list(dict.fromkeys(binding["certificate_id"] for binding in bindings))
    for uuid in expected_ids:
        raw = ctx.get("certificate_details", uuid=uuid)
        if isinstance(raw, dict) and _identity(raw) == uuid:
            rows.append(raw)
        elif raw is not None:
            error = ctx.error(CollectionError("invalid_response", "管理绑定证书单项身份或结构无效"), "certificate_details")
            state = {"complete": False, "errors": [error]}
            ctx.collections["certificate_details"] = state
            ctx.object_collections[("certificate_details", uuid)] = state
    ctx.cache["certificates"] = rows
    if rows:
        _certificate_check(ctx, systems, certificate_rows=rows, source_key="certificate_details")
    if not expected_ids:
        ctx.check("AVI-A5", "管理绑定证书", "insufficient_data", {"management_bindings": bindings, "binding_coverage": binding_coverage, "certificate_count": 0}, ["system"],
                  summary="未能确认管理接口使用哪张证书，请在管理门户证书设置中核对。", missing_fields=["management_bound_certificate_reference"])
    elif binding_gap:
        ctx.check("AVI-A5:bindings", "管理证书绑定覆盖", "insufficient_data", {"binding_coverage": binding_coverage}, ["system"],
                  summary="部分管理接口的证书对应关系未能确认，请在管理门户证书设置中核对。",
                  missing_fields=["management_certificate_binding_coverage"], limitations=["本项只核对管理接口使用的证书。", "部分管理接口使用的证书尚待核对。"])
    for uuid in expected_ids:
        if uuid not in {_identity(row) for row in rows}:
            ctx.check("AVI-A5:" + uuid, "管理绑定证书", "insufficient_data", {"certificate_id": uuid, "metadata": None}, ["system", "certificate_details"],
                      object_id=uuid, summary="未取得这张管理证书的有效期，请在证书页面核对。", missing_fields=["management_bound_certificate_metadata"])
    return rows


def _license(ctx):
    statuses = ctx.listed("license_status")
    ledgers = ctx.listed("license_ledger")
    native = [{"saas_status": _pick(s.get("saas_status"), ("connected", "enabled", "expired", "message", "name", "reserve_service_units")),
               "service_units": _pick(_dict(s.get("service_update")).get("service_units"), ("available_service_units", "used_service_units"))} for s in statuses]
    usage = [{"tier": _scalar(t.get("tier")), "usage": _pick(t.get("usage"), ("available", "consumed", "escrow", "remaining"))} for l in ledgers for t in _rows(l.get("tier_usages"))]
    expired = any(s["saas_status"].get("enabled") is True and s["saas_status"].get("expired") is True for s in native)
    ctx.check("AVI-A6", "授权与容量", "abnormal" if expired else "insufficient_data", {"native_status": native, "tier_usage": usage}, ["license_status", "license_ledger"],
              summary="已读取云授权和容量记录。本地授权另列。" if ctx.product_scope else "未取得完整本地授权有效期。", judgement="NATIVE",
              basis="云授权与本地许可分别判断。", limitations=["当前未启用云授权时，需另行核对本地许可。", "详细资料仅保留许可类型、状态和到期时间。"],
              missing_fields=[] if ctx.product_scope else ["local_license_validity_and_expiration"])


def _license_date(value):
    moment = _utc(value)
    if moment:
        return moment.isoformat()
    if isinstance(value, str):
        # Older controllers return a calendar date or a date/time without a
        # timezone. Keep the raw value and use only its calendar precision.
        try:
            return datetime.fromisoformat(value).date().isoformat()
        except ValueError:
            pass
    return None


def _local_license(ctx):
    records = []
    for controller in ctx.listed("local_license"):
        if "licenses" in controller:
            licenses = _rows(controller.get("licenses"))
        else:
            licenses = [controller] if "expired" in controller or "license_type" in controller else []
        for item in licenses:
            native_until = _dict(item.get("policy")).get("expiration_date") or item.get("valid_until")
            license_type = _scalar(item.get("license_type"))
            tiers = item.get("license_tier")
            records.append({**_pick(item, ("license_name", "license_type", "expired", "tier_type")),
                            "is_eval": isinstance(license_type, str) and license_type.upper().startswith("AVI-TRIAL-"),
                            "license_tier": [_scalar(tier) for tier in tiers if isinstance(tier, str)]
                            if isinstance(tiers, list) else [],
                            "valid_until_native": _scalar(native_until), "expiration_date": _license_date(native_until)})
        # An aggregate date is a separate fact. It cannot substitute for the
        # expiry of an individual key when the controller returned both.
        if not licenses and (aggregate := _license_date(controller.get("valid_until"))):
            records.append({"license_name": "Controller", "expiration_date": aggregate,
                            "valid_until_native": _scalar(controller["valid_until"])})
    expired = any(row.get("expired") is True for row in records)
    complete = bool(records) and all(row["expiration_date"] for row in records)
    status = "abnormal" if expired else "normal" if complete else "insufficient_data"
    ctx.check("AVI-A6-LOCAL", "本地授权", status, {"licenses": records}, ["local_license"],
              summary="设备报告存在已过期的本地授权。" if expired else "已读取本地授权到期信息。" if complete
              else "未取得完整的本地授权状态或到期时间。", judgement="NATIVE",
              missing_fields=[] if complete else ["local_license_validity_and_expiration"])


def _backup(ctx):
    configs = ctx.listed("backup_config")
    schedules = ctx.listed("schedulers")
    backups = ctx.listed("backups")
    # timestamp is not an accepted server-side sort field on the verified
    # 30.2.5 backup route. Order only the records actually collected in memory.
    backups = sorted(backups, key=lambda b: _utc(b.get("timestamp")) or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
    config_ids = {_identity(c) for c in configs if _identity(c)}
    selected = []
    for schedule in schedules:
        ref = ctx.ref(schedule.get("backup_config_ref"), {"backupconfiguration"})
        if ref and (ref["uuid"] in config_ids or "BACKUP" in str(schedule.get("scheduler_action", "")).upper()):
            selected.append(_pick(schedule, ("uuid", "name", "enabled", "scheduler_action", "frequency", "frequency_unit", "start_date_time", "end_date_time", "run_mode")))
    enabled = any(s.get("enabled") is True for s in selected)
    values = {"configuration": [_pick(c, ("uuid", "name", "save_local", "upload_to_remote_host", "upload_to_s3", "maximum_backups_stored")) for c in configs],
              "backup_schedules": selected, "automatic_backup_enabled": enabled if ctx.collections["schedulers"]["complete"] else None,
              "backup_configuration_verified": ctx.collections['backup_config']['complete'] and ctx.collections['schedulers']['complete'],
              "backup_history_complete": ctx.collections['backups']['complete'] and all(_utc(b.get('timestamp')) is not None for b in backups),
              "existing_backup_records": [{**_pick(b, ("uuid", "timestamp")), "backup_configuration": ctx.ref(b.get("backup_config_ref"), {"backupconfiguration"}),
                                            "scheduler": ctx.ref(b.get("scheduler_ref"), {"scheduler"})} for b in backups[:50]], "last_success": None, "last_failure": None, "restore_verified": None}
    configuration_complete = ctx.collections["backup_config"]["complete"] and ctx.collections["schedulers"]["complete"]
    ctx.check("AVI-A7", "备份", "attention" if configuration_complete and (not configs or not enabled) else "insufficient_data", values, ["backup_config", "schedulers", "backups"],
              summary="未配置自动备份。" if configuration_complete and (not configs or not enabled) else "已读取备份设置和现有记录，最近一次任务是否成功尚待在备份页面核对。",
              limitations=["现有备份记录未提供任务成功或失败的结果。", "未触发备份，未验证恢复。"], basis="分别核对备份设置、计划启用状态和最近任务结果。",
              missing_fields=["last_backup_success_time_and_result", "last_backup_failure_time_and_result"])


def _operations(ctx, systems):
    syslogs = ctx.listed("syslog")
    projected = []
    for system in systems:
        dns = _dict(system.get("dns_configuration"))
        ntp = _dict(system.get("ntp_configuration"))
        ntp_ips = [_ip(n) for n in ntp.get("ntp_server_list", [])] if isinstance(ntp.get("ntp_server_list"), list) else []
        ntp_ips += [_ip(n.get("server")) for n in _rows(ntp.get("ntp_servers"))]
        projected.append({"dns_servers": [_ip(s) for s in dns.get("server_list", [])] if isinstance(dns.get("server_list"), list) else [],
                          "dns_servers_present": isinstance(dns.get('server_list'), list),
                          "ntp_servers_present": isinstance(ntp.get('ntp_server_list'), list) or isinstance(ntp.get('ntp_servers'), list),
                          "dns_search_domain": _scalar(dns.get("search_domain")), "ntp_servers": list(dict.fromkeys(x for x in ntp_ips if x))})
    logs = [{"uuid": _identity(s), "name": _name(s), "servers_present": isinstance(s.get("syslog_servers"), list),
             "servers": [_pick(server, ("syslog_server", "syslog_server_port", "udp", "tls_enable")) for server in _rows(s.get("syslog_servers"))]} for s in syslogs]
    ctx.check("AVI-A8", "DNS、NTP 与远程日志", "insufficient_data", {"configuration": projected, "alert_syslog_configuration": logs,
               "alert_syslog_configuration_verified": ctx.collections["syslog"]["complete"]}, ["system", "syslog"],
              summary="已读取 DNS、时间同步和远程日志设置，实际解析、同步和日志接收情况尚待核对。", limitations=["远程日志来源只覆盖告警 syslog 配置。", "不发起 DNS/NTP/syslog 测试。"], basis="配置存在仅表示已配置。",
              missing_fields=["dns_operational_state", "ntp_synchronization_state", "remote_logging_delivery_state"])


def _index(items):
    return {_identity(item): item for item in items if _identity(item)}


def _clouds(ctx):
    configs = ctx.listed("clouds")
    runtimes = _index(ctx.listed("cloud_runtime"))
    if not configs:
        ctx.check("AVI-C1", "Cloud 与租户", "not_deployed", {"cloud_count": 0, **ctx.scope}, ["clouds"], summary="所选租户未读取到 Cloud 对象。")
    for config in configs:
        uuid = _identity(config)
        raw = _dict(ctx.get("cloud_status", uuid=uuid)) if uuid else {}
        runtime = _dict(runtimes.get(uuid))
        operation = _oper(raw) or _oper(runtime)
        if not operation and raw.get("state"):
            operation = _pick(raw, ("state", "reason"))
        values = {"configuration": _pick(config, ("uuid", "name", "vtype")), "native_runtime": _pick(runtime, ("state", "reason")), "native_status": operation}
        ctx.inventory("cloud", config, values)
        ctx.check("AVI-C1:" + (uuid or "missing-id"), "Cloud 连接状态", status, values, ["clouds", "cloud_runtime", "cloud_status"], object_id=uuid, object_name=_name(config),
                  summary=summary, judgement="NATIVE", limitations=["未直接访问 Cloud 对接环境。"])


def _cloud_registration(ctx):
    """A Cloud configuration is a registration fact, never a connection test."""
    rows = ctx.listed("clouds", query={"fields": "uuid,name,vtype,tenant_ref"})
    records = [_pick(row, ("uuid", "name", "vtype")) for row in rows]
    known = all(isinstance(row.get("vtype"), str) and row["vtype"] for row in rows)
    ctx.check("AVI-C1", "Cloud 登记", "not_applicable" if not rows else "normal" if known else "insufficient_data",
              {"configured_clouds": records, "configured_count": len(records), "connection_verified": False,
               "scope": "仅当前所选租户配置记录"}, ["clouds"],
              summary="已读取当前租户登记的 Cloud，连接是否正常需在 Cloud 页面核对。",
              limitations=["本项仅核对 Cloud 登记设置，运行情况另行查看。"],
              basis="登记设置与实际连接状态分别核对。",
              missing_fields=[] if known else ["cloud_registration_type"])


def _service_engines(ctx):
    configs = ctx.listed("ses")
    runtime_objects = ctx.listed("se_inventory")
    runtimes = _index(runtime_objects)
    if not configs:
        ctx.check("AVI-C2", "Service Engine", "insufficient_data" if runtime_objects else "not_deployed", {"count": 0, "unmatched_runtime_count": len(runtime_objects)}, ["ses", "se_inventory"],
                  summary="设置与运行清单不一致，请在对象列表中核对。" if runtime_objects else "当前租户未部署 Service Engine。", limitations=["部署后仍需验收连接、资源及业务承载情况。"])
    for config in configs:
        runtime = _dict(_dict(runtimes.get(_identity(config))).get("runtime"))
        operation = _oper(runtime)
        status, summary = _oper_result(operation)
        values = {"configuration": _pick(config, ("uuid", "name", "enable_state", "vcpus", "memory")),
                  "se_group": ctx.ref(config.get("se_group_ref"), {"serviceenginegroup"}), "runtime": operation,
                  "heartbeat": _pick(runtime.get("hb_status"), ("last_hb_req_sent", "last_hb_resp_recv", "num_hb_misses", "num_outstanding_hb")),
                  "license": _pick(runtime, ("license_state", "licensed_service_cores"))}
        status, summary = _oper_result(operation, not disabled(values))
        ctx.inventory("service_engine", config, values)
        ctx.check("AVI-C2:" + (_identity(config) or "missing-id"), "Service Engine 运行状态", status, values, ["ses", "se_inventory"],
                  object_id=_identity(config), object_name=_name(config), summary=summary, judgement="NATIVE", limitations=["这里显示分配的处理器和内存，实际用量另列。"])
        window = _metric_window()
        metric = ctx.get("se_metrics", uuid=_identity(config), query=dict(window, metric_id="se_stats.avg_cpu_usage,se_stats.avg_mem_usage,se_stats.avg_disk1_usage")) if _identity(config) else None
        ctx.check("AVI-C2:" + (_identity(config) or "missing-id") + ":resources", "Service Engine 资源采样", "insufficient_data",
                  {"metrics": _metric_rows(metric, _identity(config), window), "requested_window": window}, ["se_metrics"],
                  object_id=_identity(config), object_name=_name(config), summary="展示已有 SE 资源样本。",
                  limitations=["当前磁盘读数未涵盖所有分区。"])
    if ctx.product_scope and not configs:
        return
    groups = ctx.listed("se_groups")
    if not groups:
        ctx.check("AVI-C3", "SE 组与冗余", "not_deployed", {"count": 0}, ["se_groups"], summary="所选租户没有读取到 SE 组。")
    for group in groups:
        uuid = _identity(group)
        raw = _dict(ctx.get("se_group_runtime", uuid=uuid)) if uuid else {}
        members = [_identity(se) for se in configs if ctx.ref(se.get("se_group_ref"), {"serviceenginegroup"}) == {"type": "serviceenginegroup", "uuid": uuid}]
        values = {"configuration": _pick(group, ("uuid", "name", "ha_mode", "min_scaleout_per_vs", "max_scaleout_per_vs", "buffer_se", "max_se")),
                  "configuration_member_ids": members, "native_oper_status": _oper(raw), "actual_redundancy_confirmed": None}
        ctx.inventory("service_engine_group", group, values)
        ctx.check("AVI-C3:" + (uuid or "missing-id"), "SE 组与冗余", "insufficient_data", values, ["se_groups", "se_group_runtime"],
                  object_id=uuid, object_name=_name(group), summary="已读取高可用设置及组成员，故障接管能力尚待核对。", limitations=["组成员数量需结合业务要求核对。"],
                  missing_fields=["actual_redundancy_runtime_state"])


def _vs_and_pools(ctx):
    virtual_services = ctx.listed("virtual_services")
    vs_runtime_objects = ctx.listed("vs_inventory")
    vs_runtime = _index(vs_runtime_objects)
    vsvips = _index(ctx.listed("vsvips")) if virtual_services else {}
    application_profiles = _index(ctx.listed("application_profiles")) if virtual_services else {}
    network_profiles = _index(ctx.listed("network_profiles")) if virtual_services else {}
    pools = ctx.listed("pools")
    pool_runtime_objects = ctx.listed("pool_inventory")
    pool_runtime = _index(pool_runtime_objects)
    for objects, cid, title, keys in ((virtual_services, "AVI-C4", "虚拟服务", ["virtual_services", "vs_inventory"]), (pools, "AVI-C5", "后端池", ["pools", "pool_inventory"])):
        if not objects:
            unmatched = len(vs_runtime_objects) if cid == "AVI-C4" else len(pool_runtime_objects)
            ctx.check(cid, title, "insufficient_data" if unmatched else "not_deployed", {"count": 0, "unmatched_runtime_count": unmatched}, keys,
                      summary="设置与运行清单不一致，请在对象列表中核对。" if unmatched else "当前租户未部署这类业务对象。")
    for vs in virtual_services:
        uuid = _identity(vs)
        runtime = _dict(_dict(vs_runtime.get(uuid)).get("runtime"))
        operation = _oper(runtime)
        status, summary = _oper_result(operation, vs.get("enabled"))
        vip_ref = ctx.ref(vs.get("vsvip_ref"), {"vsvip"})
        application_ref = ctx.ref(vs.get("application_profile_ref"), {"applicationprofile"})
        network_ref = ctx.ref(vs.get("network_profile_ref"), {"networkprofile"})
        bound_vip = _dict(vsvips.get(vip_ref["uuid"])) if vip_ref else {}
        app_profile = _dict(application_profiles.get(application_ref["uuid"])) if application_ref else {}
        net_profile = _dict(network_profiles.get(network_ref["uuid"])) if network_ref else {}
        values = {"configuration": _pick(vs, ("uuid", "name", "enabled", "type")),
                  "services": [_pick(s, ("port", "port_range_end", "enable_ssl", "enable_http2", "protocol")) for s in _rows(vs.get("services"))],
                  "vip": [{"vip_id": _scalar(v.get("vip_id")), "ip_address": _ip(v.get("ip_address")), "enabled": _scalar(v.get("enabled"))} for v in _rows(vs.get("vip") or bound_vip.get("vip"))],
                  "configured_fqdns": [_scalar(v.get("fqdn")) for v in _rows(bound_vip.get("dns_info")) if isinstance(v.get("fqdn"), str)],
                  "application_profile": application_ref, "network_profile": network_ref,
                  "configured_protocol": {"application_type": _scalar(app_profile.get("type")), "network_type": _scalar(_dict(net_profile.get("profile")).get("type"))},
                  "pool": ctx.ref(vs.get("pool_ref"), {"pool"}), "pool_group": ctx.ref(vs.get("pool_group_ref"), {"poolgroup"}),
                  "se_group": ctx.ref(vs.get("se_group_ref"), {"serviceenginegroup"}), "vsvip": vip_ref,
                  "certificates": ctx.refs(vs.get("ssl_key_and_certificate_refs"), {"sslkeyandcertificate"}),
                  "ssl_profile": ctx.ref(vs.get("ssl_profile_ref"), {"sslprofile"}), "runtime": operation,
                  "percent_ses_up": _number(runtime.get("percent_ses_up"))}
        ctx.inventory("virtual_service", vs, values)
        used_keys = ["virtual_services", "vs_inventory"] + (["vsvips"] if vip_ref else []) + (["application_profiles"] if application_ref else []) + (["network_profiles"] if network_ref else [])
        ctx.check("AVI-C4:" + (uuid or "missing-id"), "虚拟服务运行状态", status, values, used_keys,
                  object_id=uuid, object_name=_name(vs), summary=summary, judgement="NATIVE", limitations=["设备运行正常时，业务入口仍需另行验收。", "后端池组部署策略、入口地址或协议未完整取得时，需在虚拟服务页面核对。"])
    backend_count = 0
    for pool in pools:
        uuid = _identity(pool)
        runtime = _dict(_dict(pool_runtime.get(uuid)).get("runtime"))
        operation = _oper(runtime)
        status, summary = _oper_result(operation, pool.get("enabled"))
        counts = _pick(runtime, ("num_servers", "num_servers_enabled", "num_servers_up"))
        if pool.get("enabled") is not False and _number(counts.get("num_servers_enabled")) not in {None, 0} and _number(counts.get("num_servers_up")) == 0:
            status, summary = "abnormal", "后端池有启用成员，但当前没有健康成员。"
        raw_monitors = pool.get("health_monitor_refs")
        monitors = ctx.refs(raw_monitors, {"healthmonitor"})
        values = {"configuration": _pick(pool, ("uuid", "name", "enabled", "lb_algorithm", "default_server_port")), "runtime": operation, "native_counts": counts,
                  "configured_server_count": len(_rows(pool.get("servers"))), "health_monitors": monitors,
                  "health_monitor_binding_observed": isinstance(raw_monitors, list) and len(raw_monitors) == len(monitors),
                  "ssl_profile": ctx.ref(pool.get("ssl_profile_ref"), {"sslprofile"})}
        ctx.inventory("pool", pool, values)
        ctx.check("AVI-C5:" + (uuid or "missing-id"), "后端池运行状态", status, values, ["pools", "pool_inventory"],
                  object_id=uuid, object_name=_name(pool), summary=summary, judgement="NATIVE", limitations=["负载分配算法需结合业务要求核对。"])
        servers = _rows(pool.get("servers"))
        if not servers:
            continue
        raw = ctx.get("server_runtime", uuid=uuid) if uuid else None
        runtime_rows = _server_rows(raw)
        enabled_count = _number(counts.get("num_servers_enabled"))
        up_count = _number(counts.get("num_servers_up"))
        availability_graded = enabled_count is not None and up_count is not None and 0 <= up_count < enabled_count
        for server in servers:
            backend_count += 1
            ip = _ip(server.get("ip"))
            port = server.get("port", pool.get("default_server_port"))
            matching = [r for r in runtime_rows if _ip(r.get("ip") or r.get("ip_addr")) == ip and r.get("port") == port]
            observed = [_oper(r) for r in matching]
            statuses = {_oper_result(o, server.get("enabled"))[0] for o in observed}
            server_status = "not_applicable" if server.get("enabled") is False or pool.get("enabled") is False else "abnormal" if "abnormal" in statuses else "normal" if statuses == {"normal"} else "insufficient_data"
            entry = {"pool_uuid": uuid, "address": ip, "port": _scalar(port), "enabled": _scalar(server.get("enabled")), "pool_enabled": _scalar(pool.get("enabled")), "observed_runtime": observed,
                     "state_conflict": len({o.get("state") for o in observed if o.get("state")}) > 1,
                     "pool_availability_graded": availability_graded}
            sid = f"{uuid}:{ip}:{port}"
            ctx.inventory("backend_server", {"uuid": "", "name": sid}, entry)
            ctx.check("AVI-C6:" + sid, "后端服务器健康状态", server_status, entry, ["pools", "server_runtime"],
                      object_id=sid, object_name=sid, summary="手动停用。" if server.get("enabled") is False else "健康情况来自 AVI Controller 当前记录，业务访问需另行验收。",
                      judgement="NATIVE", limitations=["不同 Service Engine 的健康结果有差异时，需逐项核对。"])
    if not backend_count:
        ctx.check("AVI-C6", "后端服务器", "not_deployed", {"configured_member_count": 0}, ["pools"], summary="当前租户未配置后端成员。")
    return virtual_services


def _server_rows(raw):
    if isinstance(raw, list):
        return _rows(raw)
    raw = _dict(raw)
    for key in ("results", "servers", "server_runtime", "server"):
        if isinstance(raw.get(key), list):
            return _rows(raw[key])
    return [raw] if ("ip" in raw or "ip_addr" in raw) and "port" in raw else []


def _http_projection(value):
    value = _dict(value)
    result = _pick(value, ("auth_type", "exact_http_request"))
    request = value.get("http_request")
    if isinstance(request, str):
        # Never persist request headers, query strings, bodies or authentication.
        first = request.splitlines()[0].split() if request.splitlines() else []
        if len(first) >= 2 and re.fullmatch(r"[A-Z]{3,10}", first[0]):
            path = urlsplit(first[1]).path
            if path.startswith("/"):
                result.update(method=first[0], path=path[:1024])
    result["expected_response_codes"] = [_scalar(x) for x in value.get("http_response_code", [])[:20] if isinstance(x, str)] if isinstance(value.get("http_response_code"), list) else []
    return result


def _monitors_and_tls(ctx, virtual_services, certificates):
    monitors = ctx.listed("health_monitors")
    for monitor in monitors:
        values = _pick(monitor, ("uuid", "name", "type", "monitor_port", "send_interval", "receive_timeout", "successful_checks", "failed_checks"))
        values["http_configuration"] = _http_projection(monitor.get("http_monitor") or monitor.get("https_monitor"))
        ctx.inventory("health_monitor", monitor, values)
        ctx.check("AVI-C7:" + (_identity(monitor) or "missing-id"), "健康检查配置", "insufficient_data", values, ["health_monitors"],
                  object_id=_identity(monitor), object_name=_name(monitor), summary="已读取健康检查设置，实际检查结果需在健康检查页面核对。",
                  limitations=["这里显示连续成功和失败次数的设置值。", "检查间隔和超时时间需结合业务要求核对。"])
    if not monitors:
        ctx.check("AVI-C7", "健康检查配置", "not_deployed", {"count": 0}, ["health_monitors"], summary="所选租户没有读取到健康检查对象。")
    profiles = ctx.listed("ssl_profiles")
    for profile in profiles:
        values = _pick(profile, ("uuid", "name", "type", "accepted_ciphers", "enable_ssl_session_reuse"))
        values["accepted_versions"] = [_pick(v, ("type",)) for v in _rows(profile.get("accepted_versions"))]
        values["cipher_enums"] = [_scalar(x) for x in profile.get("cipher_enums", [])[:100] if isinstance(x, str)] if isinstance(profile.get("cipher_enums"), list) else []
        ctx.inventory("ssl_profile", profile, values)
    bindings = [{"virtual_service_uuid": _identity(vs), "certificates": ctx.refs(vs.get("ssl_key_and_certificate_refs"), {"sslkeyandcertificate"}),
                 "enabled": _scalar(vs.get('enabled')),
                 "ssl_profile": ctx.ref(vs.get("ssl_profile_ref"), {"sslprofile"}),
                 "configured_domains": [_scalar(x) for x in vs.get("vh_domain_name", [])[:100] if isinstance(x, str)] if isinstance(vs.get("vh_domain_name"), list) else []} for vs in virtual_services]
    bound_profiles = {b['ssl_profile']['uuid'] for b in bindings if b.get('ssl_profile') and b.get('enabled') is not False}
    profile_values = [{'uuid': _identity(p), 'name': _name(p),
                       'accepted_versions': [_pick(v, ('type',)) for v in _rows(p.get('accepted_versions'))]}
                      for p in profiles if _identity(p) in bound_profiles]
    ctx.check("AVI-C8", "业务证书与 TLS", "insufficient_data" if virtual_services else "not_deployed",
              {"bindings": bindings, "profile_count": len(profiles), "profiles": profile_values, "certificate_fact_check_prefix": "AVI-A5:"},
              ["virtual_services", "ssl_profiles", "certificates"], summary="证书到期结论复用证书检查；TLS 配置和域名绑定供人工复核。" if virtual_services else "未部署虚拟服务，业务证书绑定与 TLS 故障识别待验收。",
              limitations=["未主动握手业务入口，未验证服务实际采用的 TLS。", "SNI 域名不能替代完整客户预期域名清单。"])


def _metric_window():
    # Standard (non-real-time) metrics are collected at five-minute intervals.
    now = datetime.now(timezone.utc)
    stop = now.replace(minute=now.minute // 5 * 5, second=0, microsecond=0)
    return {"start": (stop - timedelta(minutes=15)).isoformat(), "stop": stop.isoformat(),
            "step": 300, "limit": 3, "pad_missing_data": "false"}


_METRIC_UNITS = {"controller_stats.avg_cpu_usage": "PERCENT", "controller_stats.avg_mem_usage": "PERCENT", "controller_stats.avg_disk_usage": "PERCENT",
                 "se_stats.avg_cpu_usage": "PERCENT", "se_stats.avg_mem_usage": "PERCENT", "se_stats.avg_disk1_usage": "PERCENT",
                 "l4_client.max_open_conns": "METRIC_COUNT", "l4_client.avg_bandwidth": "BITS_PER_SECOND", "l7_server.avg_application_response_time": "MILLISECONDS", "l7_client.avg_error_responses": "PER_SECOND"}


def _metric_evidence(value):
    records = _rows(value)
    series = [series for record in records for series in _rows(record.get("series"))]
    metadata_keys = {"metric_id", "start", "stop", "step", "limit", "entity_uuid", "metric_entity", "url"}
    metadata_only = bool(records) and all(set(record) <= metadata_keys and bool(set(record) & {"metric_id", "entity_uuid", "start", "stop"}) for record in records)
    if value is None:
        classification = "no_response_or_request_failed"
    elif any("series" in record and not isinstance(record["series"], list) for record in records):
        classification = "unverified_series_shape"
    elif series:
        classification = "series_returned"
    elif any("series" in record for record in records):
        classification = "empty_series_in_requested_window"
    elif metadata_only:
        classification = "metadata_only_no_samples_in_requested_window"
    else:
        classification = "unknown_response_shape"
    return {"response_type": type(value).__name__, "series_count": len(series),
            "returned_point_count": sum(len(_rows(s.get("data"))) for s in series),
            "classification": classification,
            "reason_verified": False, "scope_note": "仅说明当前对象及请求窗口；不推断全局无资源数据或版本不支持。"}


def _annotate_usage(ctx):
    """Attach only observed configuration references; never infer by names."""
    management = is_management_module(ctx.module)
    object_keys = ("system", "certificates") if management else ("pools", "virtual_services", "system", "certificates", "health_monitors", "ssl_profiles")
    objects = {key: ctx.cache.get(key, []) for key in object_keys}
    objects = {key: value if isinstance(value, list) else [] for key, value in objects.items()}
    tenant_id = ctx.module.get("target_identity", {}).get("tenant_uuid") or ""
    edges, rejected_keys = {}, ({"system"} if management and getattr(ctx, "management_binding_coverage_incomplete", False) else set())

    def add(key, source_type, obj, value, target_type, usage, field):
        values = value if isinstance(value, list) else ([] if value is None else [value])
        observed = getattr(ctx, "reference_observations", {}).get((key, field), ctx.observations.get(key, []))
        moment = observed[-1].get("collected_at") if observed else None
        complete = ctx.collections.get(key, {}).get("complete") is True and key not in rejected_keys
        for raw_ref in values[:200]:
            ref = ctx.ref(raw_ref, {target_type})
            if ref is None:
                rejected_keys.add(key)
                continue
            edge = {"source_type": source_type, "source_id": _identity(obj), "source_name": _name(obj), "target_type": target_type, "target_id": ref["uuid"],
                    "usage": usage, "source_field": field, "source_path": ROUTES[key].path, "tenant_id": tenant_id, "collected_at": moment,
                    "reference_completeness": "complete" if complete else "partial", "configuration_only": True}
            if edge not in edges.setdefault((target_type, ref["uuid"]), []):
                edges[(target_type, ref["uuid"])].append(edge)

    for pool in objects.get("pools", []):
        add("pools", "pool", pool, pool.get("health_monitor_refs"), "healthmonitor", "pool_health_monitor", "health_monitor_refs")
        add("pools", "pool", pool, pool.get("ssl_profile_ref"), "sslprofile", "pool_tls", "ssl_profile_ref")
    for vs in objects.get("virtual_services", []):
        add("virtual_services", "virtualservice", vs, vs.get("ssl_profile_ref"), "sslprofile", "virtual_service_tls", "ssl_profile_ref")
        add("virtual_services", "virtualservice", vs, vs.get("ssl_key_and_certificate_refs"), "sslkeyandcertificate", "virtual_service_certificate", "ssl_key_and_certificate_refs")
    for system in objects["system"]:
        portal = _dict(system.get("portal_configuration"))
        secure = _dict(system.get("secure_channel_configuration"))
        add("system", "systemconfiguration", system, portal.get("sslprofile_ref"), "sslprofile", "management_portal", "portal_configuration.sslprofile_ref")
        add("system", "systemconfiguration", system, portal.get("sslkeyandcertificate_refs"), "sslkeyandcertificate", "management_portal", "portal_configuration.sslkeyandcertificate_refs")
        add("system", "systemconfiguration", system, secure.get("sslkeyandcertificate_refs"), "sslkeyandcertificate", "management_secure_channel", "secure_channel_configuration.sslkeyandcertificate_refs")

    parent_keys = {"healthmonitor": ("pools",), "sslprofile": ("system",) if management else ("pools", "virtual_services", "system"), "sslkeyandcertificate": ("system",) if management else ("virtual_services", "system")}
    kinds = {"health_monitor": "healthmonitor", "ssl_profile": "sslprofile", "certificate": "sslkeyandcertificate"}
    certificate_groups = {}
    for item in ctx.module["inventory"]:
        if item.get("object_type") != "certificate":
            continue
        sha = _dict(_dict(item.get("values")).get("x509_validity")).get("certificate_sha256")
        if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha):
            certificate_groups.setdefault(sha.lower(), []).append(item)
    additions = {}
    for item in ctx.module["inventory"]:
        target_type = kinds.get(item.get("object_type"))
        if not target_type:
            continue
        uuid = item.get("object_id", "")
        keys = parent_keys[target_type]
        complete = all(ctx.collections.get(key, {}).get("complete") is True and key not in rejected_keys for key in keys)
        usages = list(edges.get((target_type, uuid), []))
        values = item.get("values", {})
        extra = {"usages": usages, "reference_state": "referenced" if usages else "unreferenced_in_complete_selected_scope" if complete else "unknown_partial_scope",
                 "origin_status": "unknown", "reference_scope": {"tenant_id": tenant_id, "parent_sources": list(keys), "complete": complete},
                 "reference_scope_limits": ["仅覆盖当前租户管理门户与安全通道配置绑定，不据此验证实际 TLS 呈现。"] if management else ["仅覆盖明确声明的当前租户配置引用；无引用不代表全设备未使用。"]}
        if target_type == "sslkeyandcertificate":
            sha = _dict(values.get("x509_validity")).get("certificate_sha256")
            sha = sha.lower() if isinstance(sha, str) and re.fullmatch(r"[0-9a-fA-F]{64}", sha) else ""
            aliases = certificate_groups.get(sha, [item]) if sha else [item]
            merged = [edge for alias in aliases for edge in edges.get((target_type, alias.get("object_id", "")), [])]
            extra["usages"] = merged
            extra["reference_state"] = "referenced" if merged else extra["reference_state"]
            extra["identity"] = {"certificate_sha256": sha, "identity_basis": "x509_der_sha256" if sha else "target_tenant_object_uuid",
                                 "aliases": [{"object_id": a.get("object_id", ""), "name": a.get("object_name", "")} for a in aliases]}
            extra["reference_scope_limits"].append("未独立验证撤销状态。" if management else "未展开 PKI/CA 链等引用，不推断 CA 或客户端证书未使用。")
        additions[(target_type, uuid)] = extra
        values.update(ctx.public(extra))
    for check in ctx.module["checks"]:
        prefix = str(check.get("check_id", "")).split(":", 1)[0]
        target_type = {"AVI-A5": "sslkeyandcertificate", "AVI-C7": "healthmonitor"}.get(prefix)
        if target_type and (target_type, check.get("object_id", "")) in additions:
            check["values"].update(ctx.public(additions[(target_type, check["object_id"])]))
    ctx.module.setdefault("coverage", {})["reference_scope"] = {"tenant_id": tenant_id, "rejected_parent_source_keys": sorted(rejected_keys),
        "relationship_fields": (["system.portal_configuration.sslprofile_ref", "system.portal_configuration.sslkeyandcertificate_refs", "system.secure_channel_configuration.sslkeyandcertificate_refs"] if management else ["pool.health_monitor_refs", "pool.ssl_profile_ref", "virtualservice.ssl_profile_ref", "virtualservice.ssl_key_and_certificate_refs", "system.portal_configuration.sslprofile_ref", "system.portal_configuration.sslkeyandcertificate_refs", "system.secure_channel_configuration.sslkeyandcertificate_refs"]),
        "configuration_only": True, "system_origin_marker_verified": False}


def _management_gaps(ctx):
    gaps = []
    for cid, field, reason, source_keys in (
        ("AVI-A2:services", "service_states", "projection_omission", ["cluster_runtime"]),
        ("AVI-A3", "internal_disk_partitions", "not_implemented", ["controller_metrics"]),
        (("AVI-A6-LOCAL", "local_license_validity_and_expiration", "response_fields_missing", ["local_license"])
         if ctx.product_scope else ("AVI-A6", "local_license_validity_and_expiration", "not_implemented", ["license_status", "license_ledger"])),
        ("AVI-A7", "last_backup_success_failure_time_and_result", "not_implemented", ["backup_config", "schedulers", "backups"]),
        *(([("AVI-A5", "management_bound_certificate_metadata", "not_implemented", ["system"])]) if is_management_module(ctx.module) and "certificate_details" not in ROUTES else []),
    ):
        check = next((c for c in ctx.module["checks"] if c["check_id"] == cid), None)
        values = _dict(check.get("values") if check else {})
        observed = (bool(values.get("services")) if field == "service_states" else
                    bool(values.get("licenses")) and not values.get("missing_required_fields")
                    if field == "local_license_validity_and_expiration" else False)
        errors = [e for key in source_keys for e in ctx.collections.get(key, {}).get("errors", [])]
        kinds = {error.get("kind") for error in errors}
        classification = ("observed" if observed and field == "local_license_validity_and_expiration"
                          else "permission_denied" if "permission" in kinds else
                          "interface_unavailable" if "unsupported" in kinds else "source_unverified"
                          if field == "service_states" and not observed else reason)
        gap = {"check_id": cid, "field": field, "classification": classification, "resolved": observed,
               "source_status": "observed_in_existing_source" if observed else "source_unverified" if field != "last_backup_success_failure_time_and_result" else "confirmed_sources_do_not_supply_result_fields",
               "source_keys": source_keys, "version_basis": [ROUTES[key].version_basis for key in source_keys], "http_error_evidence": errors,
               "note": "已读取字段，实际能力仍待验收。" if observed else "设备未提供足够资料。"}
        gaps.append(gap)
        if check:
            check["values"]["management_evidence_gap"] = ctx.public(gap)
    ctx.module.setdefault("coverage", {})["management_data_gaps"] = ctx.public(gaps)


def _metric_rows(raw, uuid, requested):
    metrics = _rows(raw)
    if isinstance(raw, dict) and isinstance(raw.get("series"), list):
        metrics = [raw]
    output = []
    for metric in metrics:
        mid = metric.get("metric_id")
        # Some Avi responses place metric id in each series header; both shapes
        # are explicit and no unknown counter is accepted.
        series = metric.get("series")
        if not isinstance(series, list):
            continue
        for entry in _rows(series):
            header = _dict(entry.get("header"))
            requested_ids = {value for value in str(requested.get("metric_id", "")).split(",") if value}
            metric_id = next((candidate for candidate in (header.get("metric_id"), header.get("name"), entry.get("metric_id"), mid)
                              if isinstance(candidate, str) and candidate in _METRIC_UNITS and (not requested_ids or candidate in requested_ids)), None)
            if metric_id is None:
                continue
            points = []
            rejected = 0
            timestamps = set()
            start, stop = _utc(requested.get("start")), _utc(requested.get("stop"))
            expected = requested.get("limit", 15)
            raw_points = _rows(entry.get("data"))
            for point in raw_points[:max(15, expected)]:
                moment = _utc(point.get("timestamp"))
                if (value := _number(point.get("value"))) is not None and moment and start and stop and start <= moment <= stop and moment not in timestamps:
                    timestamps.add(moment)
                    points.append({"timestamp": moment.isoformat(), "value": value})
                else:
                    rejected += 1
            points.sort(key=lambda point: point["timestamp"])
            rejected += max(0, len(raw_points) - max(15, expected)) + max(0, len(points) - expected)
            points = points[-expected:]
            moments = sorted(timestamps)[-expected:]
            regular = all((b-a).total_seconds() == requested["step"] for a, b in zip(moments, moments[1:]))
            output.append({"object_id": uuid, "metric_id": metric_id, "unit": _METRIC_UNITS[metric_id], "requested_window": requested,
                           "returned_window": _pick(metric, ("start", "stop", "step")), "returned_sample_count": len(points), "samples": points,
                           "missing_samples": max(0, expected - len(points)), "rejected_samples": rejected,
                           "complete": len(points) == expected and regular and rejected == 0 and len(raw_points) == len(points)})
    return output


def _business_metrics(ctx, virtual_services):
    if not virtual_services:
        ctx.check("AVI-C9", "既有业务指标", "not_deployed", {"virtual_service_count": 0}, ["virtual_services"], summary="没有虚拟服务，未请求业务指标；指标及故障识别待真实场景验收。")
        return
    window = _metric_window()
    for vs in virtual_services:
        uuid = _identity(vs)
        raw = ctx.get("vs_metrics", uuid=uuid, query=dict(window, metric_id="l4_client.max_open_conns,l4_client.avg_bandwidth,l7_server.avg_application_response_time,l7_client.avg_error_responses")) if uuid else None
        values = {"metrics": _metric_rows(raw, uuid, window), "requested_window": window}
        ctx.check("AVI-C9:" + (uuid or "missing-id"), "虚拟服务既有指标", "insufficient_data", values, ["vs_metrics"],
                  object_id=uuid, object_name=_name(vs), summary="已读取部分业务指标，负载趋势需结合业务情况核对。", limitations=["仅核对本次取得的读数。"])


def collect_avi(target, credential, *, cancel_requested=None, transport_factory=ReadTransport, inspection_scope=None):
    """Read Controller management and data-plane checks via an AVI session."""
    from .customer_text import check_advice
    if target.product != "avi":
        raise ValueError("AVI 采集器只接受 AVI Controller 目标。")
    inspection_scope = PRODUCT_SCOPE_ID if inspection_scope is None else inspection_scope
    scope = resolve_scope("avi", inspection_scope)
    routes = select_routes("avi", ROUTES, inspection_scope)
    product_scope = scope.scope_id == PRODUCT_SCOPE_ID
    matrix = management_check_matrix()
    if product_scope:
        matrix.extend(row for row in CHECK_MATRIX if row["id"] in {"AVI-A6-LOCAL", "AVI-C2", "AVI-C4", "AVI-C5", "AVI-C6"})
    try:
        transport = transport_factory(target, credential, routes, cancel_requested=cancel_requested,
                                      timeout=10.0, request_budget=120, page_budget=20,
                                      record_budget=2000, min_interval=0.5)
    except CollectionError as exc:
        module = mark_management_scope(new_module(target), inspection_scope)
        module["errors"].append(exc.as_dict())
        for row in matrix:
            module["checks"].append(make_check(row["id"], row["title"], "collection_failed", values={},
                                               summary="无法建立连接，请核对设备地址和连接。", recommendation=check_advice("avi", row["id"]),
                                               verification="unverified", completeness="incomplete"))
        return finish_module(sanitize_public(module, secrets=getattr(credential, "secret_values", (credential.password,))))
    ctx = _Collection(target, credential, transport, product_scope=product_scope)
    mark_management_scope(ctx.module, inspection_scope)
    systems = []

    def read_system():
        nonlocal systems
        systems = ctx.listed("system")
        _management_certificates(ctx, systems)

    phases = [
        ("cluster_runtime", lambda: _cluster_and_resources(ctx)), ("alerts", lambda: _alarms(ctx)),
        ("license_status", lambda: _license(ctx)), ("backup_config", lambda: _backup(ctx)),
        ("clouds", lambda: _cloud_registration(ctx)), ("system", read_system),
        ("system", lambda: _operations(ctx, systems)),
    ]
    if product_scope:
        phases.extend((
            ("local_license", lambda: _local_license(ctx)), ("ses", lambda: _service_engines(ctx)),
            ("virtual_services", lambda: _vs_and_pools(ctx)),
        ))
    logged_in = False
    try:
        transport.check_cancelled()
        set_version = getattr(transport, "set_avi_version", None)
        if set_version:
            set_version(None)
        try:
            transport.login_avi()
        except CollectionError as exc:
            details = ctx.public(dict(exc.as_dict(), source="/login"))
            ctx.module["errors"].append(details)
            status = "cancelled" if exc.kind == "cancelled" else "collection_failed"
            ctx.module["checks"].append(make_check("AVI-LOGIN", "Controller 接口认证", status,
                                                   summary="Controller 会话登录未完成。请核对连接和账号。",
                                                   sources=[make_source("/login", method="POST", version_basis=DOC)],
                                                   recommendation="请核对设备连接、账号和登录权限。",
                                                   verification=ctx.verification, completeness="incomplete"))
            can_continue = False
        else:
            logged_in = True
            can_continue = True
        try:
            if can_continue:
                can_continue = _version_and_scope(ctx)
        except Exception as exc:
            ctx.error(exc, "version")
            can_continue = not isinstance(exc, CollectionError) or exc.kind not in {"authentication", "cancelled", "rate_limit"}
        if can_continue:
            for key, phase in phases:
                try:
                    transport.check_cancelled()
                    phase()
                except Exception as exc:
                    ctx.error(exc, key)
                    if isinstance(exc, CollectionError) and exc.kind == "cancelled":
                        break
                if getattr(transport, "metrics", {}).get("circuit_open") in {"authentication", "rate_limit"}:
                    break
    except CollectionError as exc:
        ctx.error(exc, "version")
    finally:
        try:
            if logged_in:
                transport.logout_avi()
        except CollectionError as exc:
            ctx.module["errors"].append(ctx.public(dict(exc.as_dict(), source="/logout")))
        finally:
            transport.close()
            ctx.module["request_metrics"] = ctx.public(getattr(transport, "metrics", {}))
            ctx.module["transport_security"] = ctx.public(getattr(transport, "transport_security", {}))
    existing = {str(c.get("check_id", "")).split(":", 1)[0] for c in ctx.module["checks"]}
    cancelled = bool(cancel_requested and cancel_requested()) or any(e.get("kind") == "cancelled" for e in ctx.module["errors"])
    if "AVI-LOGIN" not in existing:
        for row in matrix:
            if row["id"] not in existing:
                ctx.module["checks"].append(make_check(row["id"], row["title"], "cancelled" if cancelled else "insufficient_data", values={},
                                                     summary="本次没有取得足以完成该项判断的数据。", sources=[ctx.source(key) for key in row["source"]],
                                                     basis=row["judgement_basis"], limitations=[row["limitations"]], recommendation=check_advice("avi", row["id"]),
                                                     verification="unverified", completeness="incomplete"))
    if cancelled:
        ctx.module["collection_state"] = "cancelled"
    if product_scope:
        ctx.module["limitations"].append("数据面检查仍待业务环境验收。")
    ctx.module["limitations"].append("巡检使用设备已有记录，未测试业务流量。")
    _annotate_usage(ctx)
    _management_gaps(ctx)
    return finish_module(ctx.public(ctx.module))
