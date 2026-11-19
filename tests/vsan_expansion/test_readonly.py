"""Static guard scans source text, API call sites, SDK imports and scripts."""
import ast
from pathlib import Path
import re

import pytest

from vstacklens.vsan_expansion.readers.guard import READ_METHODS, query
from vstacklens.vsan_expansion.executor.operations import WHITELIST, UNDO_WHITELIST

PACKAGE = Path(__file__).resolve().parents[2] / "src" / "vstacklens" / "vsan_expansion"
QUERY_OBJECT_EXCEPTIONS = {"CreateContainerView", "CreateFilter", "DestroyView", "DestroyPropertyFilter"}
QT_ENUMS = {"SelectRows"}  # QAbstractItemView row-selection enum, not a method.
LIVE_BACKEND = PACKAGE / "executor" / "live_backend.py"


def sdk_aliases():
    tree = ast.parse(LIVE_BACKEND.read_text(encoding="utf-8"))
    assignment = next(n for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "SDK_ALIAS" for t in n.targets))
    mapping = ast.literal_eval(assignment.value)
    assert set(mapping) <= set(WHITELIST) | set(UNDO_WHITELIST)
    return set(mapping.values())
WRITE_NAME = re.compile(r"\b(?:Create|Add|Remove|Update|Reconfigure|Move|Enter|Exit|Set|Rescan|Refresh|Acknowledge|Assign|Initialize|Select|Start|Stop|Restart|Enable|Disable|Destroy|Reset|Reboot|PowerOn|PowerOff|Evacuate|Recommission|Wipe)[A-Z][A-Za-z0-9_]*\b|\b[A-Za-z][A-Za-z0-9_]*(?:_Task|Task)\b|\b(?:VsanClusterReconfig|VsanRemediate[A-Za-z]*|RebuildDiskMapping)\b")
POWERSHELL_WRITE = re.compile(r"(?im)^\s*(?:\$\w+\s*=\s*)?(?:New|Set|Add|Remove|Start|Stop|Restart|Enable|Disable|Move|Clear|Reset|Initialize)-[A-Za-z]+")
SESSION_CERTIFICATE_COMMAND = "Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -ParticipateInCEIP $false -Scope Session -Confirm:$false"


def forbidden_names(text):
    return {match.group(0) for match in WRITE_NAME.finditer(text)} - QUERY_OBJECT_EXCEPTIONS - QT_ENUMS


def test_writer_names_only_appear_as_allowlisted_executor_strings():
    problems = []
    for file in PACKAGE.rglob("*"):
        if file.suffix not in {".py", ".ps1"}:
            continue
        text = file.read_text(encoding="utf-8-sig")
        names = forbidden_names(text)
        in_executor = "executor" in file.relative_to(PACKAGE).parts
        allowed = {name.rsplit(".", 1)[-1].split("(")[0] for name in set(WHITELIST) | set(UNDO_WHITELIST)} if in_executor else set()
        if file == LIVE_BACKEND:
            allowed |= sdk_aliases()
        if names - allowed:
            problems.append(f"{file.relative_to(PACKAGE)}: {sorted(names - allowed)}")
        for line in text.splitlines():
            if POWERSHELL_WRITE.search(line) and not (file.name == "powercli.py" and line.strip() == SESSION_CERTIFICATE_COMMAND):
                problems.append(f"{file.name}: PowerShell 会话例外以外的写命令 {line.strip()}")
        if in_executor and file.suffix == ".py":
            tree = ast.parse(text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and (forbidden_names(node.func.attr) or file == LIVE_BACKEND and node.func.attr in sdk_aliases()):
                    problems.append(f"{file.name}:{node.lineno}: 写方法必须是字符串，不能是真实调用")
    assert not problems, "\n".join(problems)


def test_sdk_imports_only_exist_in_readers_and_no_dynamic_method_bypass():
    problems = []
    for file in PACKAGE.rglob("*.py"):
        tree = ast.parse(file.read_text(encoding="utf-8-sig"))
        in_readers = "readers" in file.relative_to(PACKAGE).parts
        in_executor = "executor" in file.relative_to(PACKAGE).parts
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                names = [n.name for n in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                if not in_readers and file != LIVE_BACKEND and any(n.startswith(("pyVmomi", "pyVim", "vsanapiutils")) or "powercli_backend" in n for n in names):
                    problems.append(f"{file.name}:{node.lineno}: SDK 越过 readers")
                if in_executor and file != LIVE_BACKEND and any(n.startswith(("pyVmomi", "pyVim", "vsanapiutils", "subprocess", "urllib")) for n in names):
                    problems.append(f"{file.name}:{node.lineno}: 模拟执行器不得导入 SDK／网络传输")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Call):
                func = node.func
                if isinstance(func.func, ast.Name) and func.func.id == "getattr" and len(func.args) >= 2:
                    if in_readers and not isinstance(func.args[1], ast.Constant) and file.name != "guard.py":
                        problems.append(f"{file.name}:{node.lineno}: 动态方法调用绕过白名单")
    assert not problems, "\n".join(problems)


def test_live_sdk_dynamic_dispatch_is_only_in_gate_wrapped_exit():
    tree = ast.parse(LIVE_BACKEND.read_text(encoding="utf-8"))
    backend = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "LiveBackend")
    exits = []
    for method in backend.body:
        if not isinstance(method, ast.FunctionDef):
            continue
        for node in ast.walk(method):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Call) and isinstance(node.func.func, ast.Name) and node.func.func.id == "getattr":
                exits.append(method.name)
    assert exits == ["_invoke"]
    invoke = next(n for n in backend.body if isinstance(n, ast.FunctionDef) and n.name == "_invoke")
    assert isinstance(invoke.body[1], ast.Expr) and isinstance(invoke.body[1].value, ast.Call)
    assert invoke.body[1].value.func.attr == "_gate"
    assert set(sdk_aliases())


def test_runtime_allowlist_has_only_queries_and_query_objects():
    assert all(not forbidden_names(name) for name in READ_METHODS)
    # pyVmomi names the session ContainerView cleanup Destroy; guard additionally
    # requires its SDK wsdlName to be DestroyView, never ManagedEntity.Destroy.
    assert all(name == "Destroy" or name.startswith(("Query", "Get", "Find", "VsanQuery", "VsanClusterGet", "VSANVcGet", "PbmQuery", "Retrieve", "Fetch", "Current", "CreateContainerView", "CreateFilter", "DestroyView")) for name in READ_METHODS)


def test_powercli_session_certificate_exception_is_exact_and_unique():
    source = (PACKAGE / "readers" / "powercli.py").read_text(encoding="utf-8")
    lines = [line.strip() for line in source.splitlines() if re.search(r"\bSet-PowerCLIConfiguration\b", line)]
    assert lines == [SESSION_CERTIFICATE_COMMAND]


@pytest.mark.parametrize("name", ["AddStandaloneHost_Task", "EnterMaintenanceMode_Task", "UpdateDnsConfig", "InitializeDiskMappings", "CheckAddHostEvc_Task", "StartService", "SelectVnicForNicType", "VsanClusterReconfig"])
def test_guard_rejects_write_attempt_before_touching_target(name):
    class Target:
        def __getattr__(self, key):
            raise AssertionError("拒绝的方法不得触达目标")
    with pytest.raises(PermissionError):
        query(Target(), name)


@pytest.mark.parametrize("sample", ["target.UpdateDnsConfig(value)", "getattr(target, 'AddHost_Task')(spec)", "method = 'InitializeDiskMappings'", "steps = [{'method': 'ExitMaintenanceMode_Task'}]"])
def test_static_scanner_detects_calls_and_strings(sample):
    assert forbidden_names(sample)


@pytest.mark.parametrize("alias", ["VsanQueryVcClusterHealthSummary", "QueryClusterHealthSummary"])
def test_health_gate_has_no_non_cached_fallback(alias):
    with pytest.raises(PermissionError):
        query(None, alias)
    with pytest.raises(PermissionError):
        query(None, alias, fetchFromCache=False)
