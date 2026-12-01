"""Narrow PowerCLI esxcli bridge. Fixed commands, stdin secrets, no SSH."""
from __future__ import annotations

import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from ..model import clean

# Do not use the incumbent script: it also supports logs and session settings.
# This fixed script accepts no command text. The single Session-only TLS policy
# command below is explicitly authorized for R-01; it changes no target setting.
SCRIPT = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$connection = $null
$result = @{status='error'; data=@{}; error=''}
try {
    Import-Module VMware.VimAutomation.Core -ErrorAction Stop | Out-Null
    $null = & {
    Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCEIP $false -Scope Session -Confirm:$false
    }
    $secret = ConvertTo-SecureString ([string]$request.password) -AsPlainText -Force
    $credential = [PSCredential]::new([string]$request.username, $secret)
    $connectionArgs = @{Server=$request.server; Credential=$credential; NotDefault=$true; Force=$true; ErrorAction='Stop'}
    if ($request.operation -eq 'hostname') { $connectionArgs.Port = [int]$request.port }
    $connection = Connect-VIServer @connectionArgs
    $hosts = @(Get-VMHost -Server $connection -ErrorAction Stop)
    $matches = @($hosts | Where-Object { $_.Id -eq ('HostSystem-' + $request.host_id) })
    if ($matches.Count -eq 0) { $matches = @($hosts | Where-Object { $_.Name -eq $request.host_name }) }
    if ($request.operation -eq 'hostname') {
        $si = Get-View -Id ServiceInstance -Server $connection -ErrorAction Stop
        if ($si.Content.About.ApiType -ne 'HostAgent') { throw 'Expected an ESXi HostAgent endpoint' }
        $matches = @($hosts | Where-Object { $_.ExtensionData.Hardware.SystemInfo.Uuid -eq $request.host_uuid })
        if ($hosts.Count -ne 1) { throw 'Expected a direct session to one ESXi host' }
    }
    if ($matches.Count -ne 1) { throw 'Host identity is missing or ambiguous in connected inventory' }
    $hostObject = $matches[0]
    $cli = Get-EsxCli -VMHost $hostObject -Server $connection -V2 -ErrorAction Stop
    if ($request.operation -eq 'drivers') {
        $result.data.nics = @()
        foreach ($nic in @($cli.network.nic.list.Invoke())) {
            try { $result.data.nics += @{device=[string]$nic.Name; data=@($cli.network.nic.get.Invoke(@{nicname=[string]$nic.Name})); status='ok'} }
            catch { $result.data.nics += @{device=[string]$nic.Name; status='error'; error=$_.Exception.Message} }
        }
        $result.data.hbas = @()
        foreach ($entry in @(@{kind='sas'}, @{kind='fc'})) {
            try {
                $rows = if ($entry.kind -eq 'sas') { @($cli.storage.san.sas.list.Invoke()) } else { @($cli.storage.san.fc.list.Invoke()) }
                $result.data.hbas += @{kind=$entry.kind; data=$rows; status='ok'}
            } catch { $result.data.hbas += @{kind=$entry.kind; status='error'; error=$_.Exception.Message} }
        }
    } elseif ($request.operation -eq 'hostname') {
        $result.data = $cli.system.hostname.get.Invoke()
    } elseif ($request.operation -eq 'boot_devices') {
        $result.data = @($cli.storage.core.device.list.Invoke())
    } elseif ($request.operation -eq 'ping_large') {
        $result.data = @($cli.network.diag.ping.Invoke(@{host=[string]$request.ip; interface=[string]$request.vmk; count=3; df=$true; size=[int]$request.size}))
    } elseif ($request.operation -eq 'ping') {
        $result.data = @($cli.network.diag.ping.Invoke(@{host=[string]$request.ip; interface=[string]$request.vmk; count=3}))
    } else { throw 'Operation is outside the read-only allowlist' }
    $result.status = 'ok'
} catch { $result.error = $_.Exception.Message }
finally {
    if ($null -ne $connection) { Disconnect-VIServer -Server $connection -Confirm:$false -Force -ErrorAction SilentlyContinue | Out-Null }
}
if ($request.password) { $result.error = ([string]$result.error).Replace([string]$request.password, '[凭据已隐藏]') }
$request.password = $null
$secret = $null
$credential = $null
$connectionArgs = $null
[Console]::Out.Write(($result | ConvertTo-Json -Depth 30 -Compress))
'''


class PowerCli:
    def __init__(self, runtime: Path | None = None, cancelled=None, timeout: float = 90):
        candidates = [runtime, Path(os.environ["VSTACKLENS_COLLECTOR_RUNTIME"]) if os.environ.get("VSTACKLENS_COLLECTOR_RUNTIME") else None,
                      Path(sys.prefix).parent / ".tools" / "collector-runtime", Path(__file__).resolve().parents[4] / ".tools" / "collector-runtime"]
        self.runtime = next((p for p in candidates if p and (p / "powershell" / "pwsh.exe").is_file()), None)
        self.cancelled = cancelled or (lambda: False)
        self.timeout = timeout

    def run(self, server, username, password, host_id, host_name, operation, *, ip="", vmk="", size=None, host_uuid="", port=443):
        if operation not in ("drivers", "ping", "ping_large", "boot_devices", "hostname"):
            raise PermissionError("esxcli 操作不在只读白名单中")
        if operation == "hostname" and not host_uuid:
            raise ValueError("主机名直连读回需要核对硬件 UUID")
        if operation in ("ping", "ping_large"):
            address = ipaddress.ip_address(ip)
            if address.version != 4 or not vmk.startswith("vmk") or not vmk[3:].isdigit():
                raise ValueError("探测需要 IPv4 和明确的 vmk 名称")
        if operation == "ping_large" and (not isinstance(size, int) or isinstance(size, bool) or not 548 <= size <= 8972):
            raise ValueError("IPv4 大包负载必须为规划 MTU-28，且在 548～8972 字节范围内")
        if self.runtime is None:
            raise RuntimeError("自带 PowerCLI runtime 不存在；无法经 vSphere 读取 esxcli 数据")
        request = {"server": server, "username": username, "password": password, "host_id": host_id,
                   "host_name": host_name, "operation": operation, "ip": ip, "vmk": vmk, "size": size,
                   "host_uuid": host_uuid, "port": port}
        env = os.environ.copy()
        env["PSModulePath"] = str(self.runtime / "modules") + os.pathsep + str(self.runtime / "powershell" / "Modules")
        env["POWERSHELL_TELEMETRY_OPTOUT"] = "1"
        local = env.get("LOCALAPPDATA")
        if not local:
            raise RuntimeError("LOCALAPPDATA 未配置，不能隔离 PowerCLI 本地缓存")
        child_data = Path(local) / "VStackLens" / "vsan-expansion" / "powercli-local"
        child_data.mkdir(parents=True, exist_ok=True)
        env["LOCALAPPDATA"] = str(child_data)
        env["APPDATA"] = str(child_data)
        env["PSModuleAnalysisCachePath"] = str(child_data / "ModuleAnalysisCache")
        process = subprocess.Popen([str(self.runtime / "powershell" / "pwsh.exe"), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", SCRIPT],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   encoding="utf-8", errors="replace", env=env,
                                   creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0)
        data = json.dumps(request, ensure_ascii=True)
        deadline = time.monotonic() + self.timeout
        with process:
            while True:
                try:
                    stdout, _ = process.communicate(input=data, timeout=0.2)
                    break
                except subprocess.TimeoutExpired:
                    data = None
                    if self.cancelled() or time.monotonic() > deadline:
                        process.kill()
                        process.communicate()
                        raise RuntimeError("读取已取消" if self.cancelled() else "PowerCLI 只读请求超时")
        if process.returncode:
            raise RuntimeError("PowerCLI 进程失败；未转发可能含凭据的进程标准错误")
        try:
            result = clean(json.loads(stdout), (password,))
        except (ValueError, TypeError) as exc:
            raise RuntimeError("PowerCLI 未返回有效 JSON 结果") from exc
        if result.get("status") != "ok":
            raise RuntimeError(str(result.get("error") or "PowerCLI 读取失败"))
        return result["data"]


def flatten_driver_info(data):
    """No guessed firmware. Preserve unreturned fields as None."""
    def rows(value):
        return value if isinstance(value, list) else [value] if isinstance(value, dict) else []
    nics, hbas = [], []
    for row in rows(data.get("nics")):
        details = rows(row.get("data"))
        detail = details[0] if len(details) == 1 else {}
        nested = detail.get("NICInfo")
        if isinstance(nested, list) and len(nested) == 1 and isinstance(nested[0], dict):
            detail = nested[0]
        elif isinstance(nested, dict):
            detail = nested
        driver = detail.get("DriverInfo") or detail.get("Driver Info") or {}
        if not isinstance(driver, dict):
            driver = {}
        nics.append({"device": row.get("device"), "model": detail.get("Description"),
                     "driver": " ".join(str(v) for v in (driver.get("Driver"), driver.get("Version")) if v) or None,
                     "firmware": driver.get("FirmwareVersion") or driver.get("Firmware Version"),
                     "read_status": row.get("status"), "error": row.get("error", "")})
    for group in rows(data.get("hbas")):
        for row in rows(group.get("data")):
            hbas.append({"device": row.get("DeviceName") or row.get("Adapter"), "model": row.get("ModelDescription") or row.get("Model"),
                         "driver": " ".join(str(v) for v in (row.get("DriverName") or row.get("Driver"), row.get("DriverVersion")) if v) or None,
                         "firmware": row.get("FirmwareVersion") or row.get("Firmware Version"), "read_status": group.get("status"), "error": group.get("error", "")})
        if group.get("status") != "ok" and not rows(group.get("data")):
            hbas.append({"device": None, "model": None, "driver": None, "firmware": None, "read_status": "error", "error": group.get("error", "")})
    return {"nics": nics, "hbas": hbas, "raw": data}


def ping_reply(data):
    for row in data if isinstance(data, list) else [data]:
        if not isinstance(row, dict):
            continue
        for name in ("Received", "PacketsReceived", "Packets Received"):
            if name in row:
                return int(row[name]) > 0
        stats = row.get("Summary") or row.get("Statistics")
        if isinstance(stats, (dict, list)):
            result = ping_reply(stats)
            if result is not None:
                return result
    return None


def received_packets(data):
    """Explicit packet counts, for the final check's three-of-three criterion."""
    for row in data if isinstance(data, list) else [data]:
        if not isinstance(row, dict):
            continue
        for key in ("Received", "PacketsReceived", "Packets Received"):
            if key in row:
                try:
                    return int(row[key])
                except (TypeError, ValueError):
                    return None
        for key in ("Summary", "Statistics"):
            if isinstance(row.get(key), (dict, list)):
                count = received_packets(row[key])
                if count is not None:
                    return count
    return None
