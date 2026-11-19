from __future__ import annotations

import socket
import ssl
import urllib.parse
from dataclasses import dataclass
from typing import Any


CONNECT_TIMEOUT_SECONDS = 6.0


@dataclass(frozen=True, slots=True)
class VCenterEndpoint:
    original: str
    host: str
    port: int = 443

    @property
    def base_url(self) -> str:
        return f"https://{self.host}:{self.port}" if self.port != 443 else f"https://{self.host}"


@dataclass(frozen=True, slots=True)
class ProbeResult:
    status: str
    message: str
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "success"

    def as_dict(self) -> dict[str, str]:
        return {"status": self.status, "message": self.message, "detail": self.detail}


def _exception_chain(error: BaseException) -> list[BaseException]:
    result, seen = [], set()
    current = error
    while isinstance(current, BaseException) and id(current) not in seen:
        result.append(current)
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return result


def redact_diagnostic_credentials(value: Any, *secrets: str) -> str:
    """Preserve technical exception wording while removing credential values."""
    from vstacklens.application.artifact_safety import redact_credentials
    return redact_credentials(value, *secrets)


def classify_connection_failure(error: BaseException, host: str = '', port: int = 443,
                                *, secrets: tuple[str, ...] = ()) -> dict[str, Any]:
    """Classify and redact connection failures without additional probes."""
    from vstacklens.application.artifact_safety import sanitize_text
    chain = _exception_chain(error)
    raw = ' | '.join(f'{type(item).__name__}: {item}' for item in chain)
    lower = raw.casefold()
    names = {type(item).__name__.casefold() for item in chain}
    if any(isinstance(item, socket.gaierror) for item in chain) or any(word in lower for word in
            ('getaddrinfo', 'name or service not known', 'nodename nor servname', 'no such host')):
        category = 'dns_failure'
        message = '无法解析填写的 vCenter 名称。'
        actions = ['检查名称拼写、DNS 配置及本机能否解析该名称。']
    elif ('nopermission' in names or 'nopermission' in lower or 'permission denied' in lower
          or '403 forbidden' in lower or isinstance(error, PermissionError)):
        category = 'permission_denied'
        message = '账号权限不足，无法访问 vCenter 所需接口。'
        actions = ['请管理员核对该账号的 vCenter 角色及目标对象的访问权限。']
    elif ('invalidlogin' in names or 'invalidlogin' in lower or 'incorrect user name or password' in lower
          or 'invalid credentials' in lower or '401 unauthorized' in lower):
        category = 'invalid_login'
        message = 'vCenter 用户名或密码不正确。'
        actions = ['核对用户名、身份源和密码，并检查账号是否被锁定。']
    elif any(isinstance(item, ssl.SSLError) for item in chain) or any(word in lower for word in
            ('tls handshake', 'ssl handshake', 'wrong version number', 'unsupported protocol')):
        category = 'tls_handshake_failed'
        message = '与 vCenter 建立加密连接失败。'
        actions = [f'确认填写的端口是 vCenter 的 HTTPS 端口（默认 443，当前 {port}）。',
                   '确认本机到 vCenter 之间没有代理或安全设备拦截。']
    elif (any(isinstance(item, (TimeoutError, ConnectionError)) for item in chain)
          or any(word in lower for word in ('10060', '10061', 'timed out', 'timeout', 'connection refused', '连接超时', '连接被拒绝'))):
        category = 'port_unreachable'
        message = '连接 vCenter 超时或 API 端口不可达。'
        actions = [f'确认本机能够访问 vCenter 的 {port} 端口。', '检查 vCenter 服务和网络访问策略。']
    elif ('parseerror' in names or any(word in lower for word in ('sdk', '503', '502', 'service unavailable',
            'unexpected response', 'expaterror', 'xml parse', 'invalid xml', 'unexpected end of file'))):
        category = 'sdk_unavailable'
        message = 'vCenter SDK 接口不可用或返回了非预期内容。'
        actions = ['确认 vCenter 的 SDK 服务正在运行，并检查 https://<地址>/sdk 是否可访问。']
    else:
        category = 'other'
        message = '连接 vCenter 未成功，请查看详细异常。'
        actions = ['核对地址和连接条件，必要时请管理员查看诊断信息。']
    result: dict[str, Any] = {'category': category, 'message': message, 'suggested_actions': actions,
        'exception_type': type(error).__name__, 'detail': redact_diagnostic_credentials(raw, *secrets),
        'address': sanitize_text(host, *secrets, max_chars=None), 'port': port, 'port_number': port}
    def clean(value, key=''):
        if isinstance(value, dict):
            return {name: clean(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [clean(item) for item in value]
        if isinstance(value, str) and key in {'detail', 'exception_type'}:
            return redact_diagnostic_credentials(value, *secrets)
        return sanitize_text(value, *secrets, max_chars=None) if isinstance(value, str) else value
    return clean(result)


def display_connection_diagnostic(diagnostic: dict[str, Any]) -> dict[str, Any]:
    """Present legacy certificate failures under the current connection policy."""
    if not str(diagnostic.get('category') or '').startswith('certificate_'):
        return diagnostic
    display = dict(diagnostic)
    display.update(category='tls_handshake_failed', message='与 vCenter 建立加密连接失败。',
                   suggested_actions=['确认填写的端口是 vCenter 的 HTTPS 端口（默认 443）。',
                                      '确认本机到 vCenter 之间没有代理或安全设备拦截。'],
                   detail='历史连接失败，请重新测试连接。')
    return display


def format_connection_diagnostic(diagnostic: dict[str, Any]) -> str:
    """Format already-sanitized diagnosis for the UI, clipboard and report."""
    diagnostic = display_connection_diagnostic(diagnostic)
    lines = [str(diagnostic.get('message') or '连接未成功。')]
    lines.extend(f'建议：{action}' for action in diagnostic.get('suggested_actions', []) if action)
    port_number = diagnostic.get('port_number')
    if not isinstance(port_number, int):
        port_number = diagnostic.get('port') if isinstance(diagnostic.get('port'), int) else 443
    lines.append(f"目标：{diagnostic.get('address') or '未记录'}:{port_number}")
    port = diagnostic.get('port_probe') or {}
    if port:
        lines.append(f"端口检测：{port.get('message') or port.get('status') or '未记录'}")
        if port.get('detail'):
            lines.append('端口详情：' + str(port['detail']))
    lines.append('技术详情：' + str(diagnostic.get('detail') or '未记录'))
    from vstacklens.reports.customer_names import hide_rule_ids
    return hide_rule_ids('\n'.join(lines))


def log_connection_failure(diagnostic: dict[str, Any]) -> None:
    from vstacklens.application.logging_config import get_logger
    get_logger(__name__).warning(
        'vCenter connection failed address=%s port=%s category=%s exception=%s detail=%s',
        diagnostic.get('address', ''), diagnostic.get('port', 443), diagnostic.get('category', 'other'),
        diagnostic.get('exception_type', ''), diagnostic.get('detail', ''),
    )


def normalize_vcenter_address(value: str, default_port: int = 443) -> VCenterEndpoint:
    text = str(value or "").strip()
    if not text:
        raise ValueError("请填写 vCenter 地址。")
    candidate = text if "://" in text else f"https://{text}"
    parsed = urllib.parse.urlparse(candidate)
    host = parsed.hostname or parsed.path.split("/", 1)[0]
    if not host:
        raise ValueError("vCenter 地址格式无效，请输入 IP 或主机名。")
    return VCenterEndpoint(original=text, host=host.strip("[]"), port=parsed.port or default_port or 443)


def friendly_connection_error(error: Any) -> str:
    exc = error if isinstance(error, BaseException) else RuntimeError(str(error or ''))
    return classify_connection_failure(exc)['message']


def redact_sensitive(value: Any, *secrets: str) -> str:
    from vstacklens.application.artifact_safety import sanitize_text
    return sanitize_text(value, *secrets)


def socket_probe(host: str, port: int = 443, timeout: float = CONNECT_TIMEOUT_SECONDS) -> ProbeResult:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ProbeResult("success", f"{host}:{port} 可连接。")
    except Exception as exc:  # noqa: BLE001 - diagnostics must preserve customer-readable failure.
        return ProbeResult("failed", friendly_connection_error(exc), str(exc))


def diagnostic_properties(*, mode: str, port: ProbeResult, sdk: ProbeResult, security_warnings: list[str] | None = None) -> dict[str, Any]:
    return {
        "collection_mode": mode,
        "collection_mode_label": {
            "sdk": "完整 SDK 巡检模式",
            "connection_failed": "连接诊断模式",
        }.get(mode, mode),
        "data_coverage_summary": {
            "sdk": "已通过 vSphere SDK 采集完整巡检数据，现有健康基线照常执行。",
            "connection_failed": "仅生成连接诊断报告，未采集到 vCenter 清单数据。",
        }.get(mode, ""),
        "connection_diagnostics": {
            "port": port.as_dict(),
            "sdk": sdk.as_dict(),
            "suggested_actions": [
                "确认当前电脑可以访问 vCenter 443 端口。",
                "确认账号具备 vCenter API 访问权限。",
                "如果浏览器首页可打开但 SDK 接口无响应，请联系管理员确认 vSphere SDK 服务状态。",
            ],
        },
        "security_warnings": security_warnings or [],
    }


def merge_vcenter_diagnostics(inventory: dict[str, Any], properties: dict[str, Any]) -> dict[str, Any]:
    """Attach collection mode details to the vCenter object without logging credentials."""

    for item in inventory.get("objects", []):
        if item.get("object_type") != "vCenter":
            continue
        item.setdefault("properties", {}).update(properties)
        return inventory
    return inventory
