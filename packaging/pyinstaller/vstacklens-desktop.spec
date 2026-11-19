# -*- mode: python ; coding: utf-8 -*-

import importlib.util
import os
from pathlib import Path

from PyInstaller.utils.hooks import collect_submodules


project_root = Path(SPECPATH).parents[1]
source_root = project_root / "src"

runtime_root = Path(os.environ.get("VSTACKLENS_BUILD_COLLECTOR_ROOT", project_root / ".tools" / "collector-runtime"))
if not (runtime_root / "powershell" / "pwsh.exe").is_file():
    raise RuntimeError("Bundled collector runtime missing; run packaging/stage_collector_runtime.ps1")

typst_root = Path(os.environ.get("VSTACKLENS_BUILD_TYPST_ROOT", project_root / ".tools" / "typst"))
typst_executable = typst_root / "typst.exe"
if not typst_executable.is_file():
    raise RuntimeError("Bundled Typst runtime missing; stage .tools/typst/typst.exe before packaging")
for typst_legal_file in (typst_root / "LICENSE", typst_root / "NOTICE"):
    if not typst_legal_file.is_file():
        raise RuntimeError(f"Bundled Typst legal notice missing: {typst_legal_file.name}")

rulepacks_root = project_root / "rulepacks"
if not (rulepacks_root / "deep-kb-v0" / "event_groups.yaml").is_file():
    raise RuntimeError("Bundled Deep knowledge pack missing")

datas = [
    (str(runtime_root / "manifest.json"), "collector-runtime"),
    (str(source_root / "vstacklens" / "collection" / "scripts"), "vstacklens/collection/scripts"),
    (str(runtime_root / "powershell"), "collector-runtime/powershell"),
    (str(runtime_root / "modules"), "collector-runtime/modules"),
    (str(source_root / "vstacklens" / "db" / "schema.sql"), "vstacklens/db"),
    (str(source_root / "vstacklens" / "defaults"), "vstacklens/defaults"),
    (str(source_root / "vstacklens" / "reports" / "templates"), "vstacklens/reports/templates"),
    (str(source_root / "vstacklens" / "assets"), "vstacklens/assets"),
    (str(typst_executable), "vstacklens/tools"),
    (str(project_root / "src" / "vstacklens" / "tools" / "typst-runtime.json"), "vstacklens/tools"),
    (str(typst_root / "LICENSE"), "vstacklens/tools"),
    (str(typst_root / "NOTICE"), "vstacklens/tools"),
    (str(rulepacks_root), "rulepacks"),
]

vsanapiutils_spec = importlib.util.find_spec("vsanapiutils")
if vsanapiutils_spec and vsanapiutils_spec.origin:
    datas.append((vsanapiutils_spec.origin, "."))

icon_path = source_root / "vstacklens" / "assets" / "icons" / "vstacklens.ico"

hiddenimports = collect_submodules("pyVim") + collect_submodules("pyVmomi") + collect_submodules("vsanapiutils")
hiddenimports += [
    'vstacklens.application.diagnostic_bundle',
    'vstacklens.application.local_data_cleanup',
    'vstacklens.application.secret_storage',
    'vstacklens.application.single_instance',
    'vstacklens.core.build_info',
    'vstacklens.db.maintenance',
    'vstacklens.hcl.package',
]

acceptance_build = os.environ.get('VSTACKLENS_ACCEPTANCE_BUILD') == '1'
entry_path = source_root / 'vstacklens' / 'desktop' / '__main__.py'
if acceptance_build:
    # A build-time constant; setting an environment variable on a formal exe
    # cannot enable the separate acceptance entry.
    entry_text = entry_path.read_text(encoding='utf-8')
    if entry_text.count('ACCEPTANCE_BUILD = False') != 1:
        raise RuntimeError('Acceptance build constant not found exactly once')
    acceptance_entry = Path(workpath) / 'acceptance-entry' / '__main__.py'
    acceptance_entry.parent.mkdir(parents=True, exist_ok=True)
    acceptance_entry.write_text(entry_text.replace('ACCEPTANCE_BUILD = False','ACCEPTANCE_BUILD = True'),encoding='utf-8')
    entry_path = acceptance_entry
    hiddenimports.append('vstacklens.desktop.offline_acceptance')

a = Analysis(
    [str(entry_path)],
    pathex=[str(source_root)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[] if acceptance_build else ['vstacklens.desktop.offline_acceptance'],
    noarchive=False,
    optimize=0,
)

# PyInstaller may collect an older MSVC runtime at the bundle root from Python
# extensions. Qt 6.11 requires the newer runtime shipped beside PySide6.
_root_vcruntime_names = {"vcruntime140.dll", "vcruntime140_1.dll"}
_api_set_stub_prefixes = ("api-ms-win-", "ext-ms-win-")
# The build process PATH is untrusted. Source-path filtering is the primary
# defense; the names below are a fallback for the contaminants seen in practice.
_codex_runtime_root = os.path.normcase(
    os.path.abspath(os.path.join(os.path.expanduser("~"), ".cache", "codex-runtimes"))
)
_codex_runtime_fallback_names = {
    "icuuc.dll",
    "libcrypto-3-x64.dll",
    "libssl-3-x64.dll",
    "ucrtbase.dll",
}


def _is_from_codex_runtime(source_path):
    normalized_source = os.path.normcase(os.path.abspath(str(source_path)))
    try:
        return os.path.commonpath([normalized_source, _codex_runtime_root]) == _codex_runtime_root
    except ValueError:
        return False


def _exclude_bundle_binary(binary):
    destination = str(binary[0]).replace("\\", "/").casefold()
    filename = destination.rsplit("/", 1)[-1]
    source_path = binary[1]

    if destination in _root_vcruntime_names:
        reason = "conflicting root MSVC runtime"
    elif filename.startswith(_api_set_stub_prefixes):
        reason = "bundled Windows API Set stub"
    elif _is_from_codex_runtime(source_path):
        reason = "source is outside the project under the Codex runtime cache"
    elif filename in _codex_runtime_fallback_names or (
        filename.startswith("icudt") and filename.endswith(".dll")
    ):
        reason = "known Codex runtime contaminant (filename fallback)"
    else:
        return False

    print(f"Excluding bundled binary {binary[0]!r} from {source_path!r}: {reason}")
    return True


a.binaries = [
    binary
    for binary in a.binaries
    if not _exclude_bundle_binary(binary)
]

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="VStackLens",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(icon_path),
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="VStackLens",
)
