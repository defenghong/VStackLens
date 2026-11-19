"""Two-confirmation cleanup for the fixed per-user application-data tree."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
from uuid import uuid4

from vstacklens.application.paths import app_data_dir


def _assert_no_running_desktop() -> None:
    """Also detect 0.3.0 processes, which do not own the new mutex."""
    if sys.platform != 'win32':
        raise RuntimeError('无法确认桌面程序是否已停止，未清理数据。')
    import ctypes
    from ctypes import wintypes
    class ProcessEntry(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('usage', wintypes.DWORD), ('pid', wintypes.DWORD),
                    ('heap', ctypes.c_size_t), ('module', wintypes.DWORD), ('threads', wintypes.DWORD),
                    ('parent', wintypes.DWORD), ('priority', wintypes.LONG), ('flags', wintypes.DWORD),
                    ('exe', wintypes.WCHAR * 260)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    kernel.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    for fn in (kernel.Process32FirstW, kernel.Process32NextW):
        fn.argtypes = [wintypes.HANDLE, ctypes.POINTER(ProcessEntry)]
        fn.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    snapshot = kernel.CreateToolhelp32Snapshot(2, 0)
    if not snapshot or snapshot == ctypes.c_void_p(-1).value:
        raise RuntimeError('无法确认桌面程序是否已停止，未清理数据。')
    entry = ProcessEntry()
    entry.size = ctypes.sizeof(ProcessEntry)
    try:
        if not kernel.Process32FirstW(snapshot, ctypes.byref(entry)):
            raise RuntimeError('无法读取程序进程列表，未清理数据。')
        while True:
            if entry.exe.casefold() == 'vstacklens.exe' and entry.pid != os.getpid():
                raise RuntimeError('VStackLens 仍在运行，请关闭程序后再清理。')
            if not kernel.Process32NextW(snapshot, ctypes.byref(entry)):
                if ctypes.get_last_error() != 18:  # ERROR_NO_MORE_FILES
                    raise RuntimeError('程序进程列表读取不完整，未清理数据。')
                break
    finally:
        kernel.CloseHandle(snapshot)


def _reparse(path: Path) -> bool:
    stat = path.lstat()
    return path.is_symlink() or bool(getattr(stat, 'st_file_attributes', 0) & 0x400)


def _manifest(root: Path) -> tuple[list[str], str]:
    if not root.exists():
        return [], hashlib.sha256(b'').hexdigest()
    if _reparse(root):
        raise ValueError('本机数据目录是链接，不能自动清理。')
    selected = [root / name for name in ('data', 'reports', 'cache', 'logs')]
    selected.append(root / 'config' / 'desktop_config.json')
    entries, targets = [], []
    for target in selected:
        if not target.exists():
            continue
        for parent in (target, *target.parents):
            if parent == root:
                break
            if _reparse(parent):
                raise ValueError('本机数据包含链接，不能自动清理。')
        targets.append(str(target))
        paths = [target]
        if target.is_dir():
            for directory, names, files in os.walk(target, followlinks=False):
                paths.extend(Path(directory) / name for name in names + files)
        for path in paths:
            if _reparse(path):
                raise ValueError('本机数据包含链接，不能自动清理。')
            stat = path.stat()
            entries.append((str(path.relative_to(root)), stat.st_size, stat.st_mtime_ns, stat.st_mode))
    value = json.dumps(sorted(entries), ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    return targets, hashlib.sha256(value).hexdigest()


def plan_local_data_cleanup() -> dict:
    root = app_data_dir().absolute()
    targets, digest = _manifest(root)
    return {'root': str(root), 'targets': targets, 'fingerprint': digest,
            'note': '只清理默认本机数据目录；用户自选路径中的数据库和报告不在范围内。'}


def clear_local_customer_data(plan: dict, *, first_confirmation: bool = False,
                              second_confirmation: bool = False) -> dict:
    """Require the UI to stop the app, then run this from a maintenance helper."""
    if first_confirmation is not True or second_confirmation is not True:
        raise ValueError('清除本机客户数据需要两次明确确认。')
    root = app_data_dir().absolute()
    targets, fingerprint = _manifest(root)
    if plan.get('root') != str(root) or plan.get('fingerprint') != fingerprint or plan.get('targets') != targets:
        raise RuntimeError('数据清单已变化，请重新检查并确认。')
    if not targets:
        return {'cleared': [], 'note': '没有需要清理的默认本机数据。'}
    from vstacklens.application.single_instance import WindowsSingleInstance
    guard = WindowsSingleInstance()
    if not guard.primary:
        guard.close()
        raise RuntimeError('VStackLens 仍在运行，请关闭程序后再清理。')
    quarantine = root / ('.cleanup-' + uuid4().hex)
    moved = []
    try:
        _assert_no_running_desktop()
        quarantine.mkdir()
        try:
            for text in targets:
                source = Path(text)
                destination = quarantine / source.relative_to(root)
                destination.parent.mkdir(parents=True, exist_ok=True)
                os.rename(source, destination)
                moved.append((source, destination))
        except BaseException:
            for source, destination in reversed(moved):
                if destination.exists() and not source.exists():
                    source.parent.mkdir(parents=True, exist_ok=True)
                    os.rename(destination, source)
            raise
        try:
            shutil.rmtree(quarantine)
        except OSError as exc:
            raise RuntimeError(f'部分数据仍在隔离目录 {quarantine}，请手动核对。') from exc
        return {'cleared': targets, 'note': '自定义路径中的数据未清理。'}
    finally:
        guard.close()
