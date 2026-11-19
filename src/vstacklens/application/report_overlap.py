"""Prepare a PDF privately while an already-rendered Word file is paginated."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from contextvars import copy_context
from dataclasses import dataclass
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import threading
from typing import Callable


def physical_available_memory() -> int | None:
    """Return free physical memory; unknown means overlap is not attempted."""
    try:
        if sys.platform == 'win32':
            import ctypes
            from ctypes import wintypes
            class Status(ctypes.Structure):
                _fields_ = [('length', wintypes.DWORD), ('load', wintypes.DWORD),
                            ('total_physical', ctypes.c_ulonglong), ('available_physical', ctypes.c_ulonglong),
                            ('total_pagefile', ctypes.c_ulonglong), ('available_pagefile', ctypes.c_ulonglong),
                            ('total_virtual', ctypes.c_ulonglong), ('available_virtual', ctypes.c_ulonglong),
                            ('available_extended_virtual', ctypes.c_ulonglong)]
            status = Status()
            status.length = ctypes.sizeof(Status)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
                return int(status.available_physical)
            return None
        return int(os.sysconf('SC_AVPHYS_PAGES')) * int(os.sysconf('SC_PAGE_SIZE'))
    except (OSError, AttributeError, ValueError, TypeError):
        return None


def has_overlap_memory(memory: dict) -> bool:
    available = memory.get('available_bytes')
    required = memory.get('estimated_required_bytes')
    physical = physical_available_memory()
    if not isinstance(available, int) or not isinstance(required, int) or physical is None:
        return False
    minimum = max(2 * 1024**3, 2 * required + 512 * 1024**2)
    return available >= minimum and physical >= minimum


@dataclass(slots=True)
class PreparedPdf:
    attempted: bool = False
    path: Path | None = None
    error: Exception | None = None

    def publish(self, destination: Path, *, secrets=()) -> Path:
        if self.error is not None:
            raise self.error
        if not self.attempted or self.path is None or not self.path.is_file():
            raise RuntimeError('预生成的 PDF 不可用，未发布。')
        from vstacklens.application.artifact_safety import ensure_artifacts_safe, relocate_scan_receipts
        destination = Path(destination)
        ensure_artifacts_safe([self.path], secrets=secrets)
        if destination.exists():
            raise FileExistsError(f'PDF 目标在生成期间已出现，未覆盖：{destination}')
        if os.name == 'nt':
            self.path.rename(destination)
        else:
            # Link publishes atomically without replacing an existing file.
            os.link(self.path, destination)
        relocate_scan_receipts(self.path, destination)
        return destination


@contextmanager
def prepare_pdf_during_word(word_action: Callable, pdf_action: Callable, pdf_destination: Path):
    """Yield a Word future and private PDF; never publish the PDF here.

    Word must signal after it has finished reading report data and is about to
    start its unchanged native TOC update. If it never signals, no concurrent
    PDF is prepared. Context propagation keeps exact-byte safety receipts.
    """
    from vstacklens.reports.word_toc import notify_native_word_wait

    destination = Path(pdf_destination)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        temporary = TemporaryDirectory(prefix='.vsl-pdf-overlap-', dir=destination.parent)
    except OSError:
        yield None
        return
    with temporary as directory, ThreadPoolExecutor(max_workers=1, thread_name_prefix='vsl-word') as executor:
        ready = threading.Event()
        native_started = threading.Event()
        context = copy_context()

        def notify():
            native_started.set()
            ready.set()

        def render_word():
            try:
                with notify_native_word_wait(notify):
                    return word_action()
            finally:
                ready.set()

        try:
            future = executor.submit(context.run, render_word)
        except (OSError, RuntimeError):
            yield None
            return
        ready.wait()
        prepared = PreparedPdf()
        if native_started.is_set():
            prepared.attempted = True
            prepared.path = Path(directory) / destination.name
            try:
                result = Path(pdf_action(prepared.path))
                if result != prepared.path:
                    raise RuntimeError('预生成 PDF 路径不匹配，未发布。')
            except Exception as exc:
                prepared.error = exc
        yield future, prepared
