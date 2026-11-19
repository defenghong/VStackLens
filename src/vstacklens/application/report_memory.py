"""Conservative preflight; unknown operating-system memory is not a zero."""
from __future__ import annotations

import ctypes
import os
import sys


def available_memory() -> int | None:
    if sys.platform == 'win32':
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
            return min(status.available_pagefile, status.available_virtual)
        return None
    try:
        return int(os.sysconf('SC_AVPHYS_PAGES')) * int(os.sysconf('SC_PAGE_SIZE'))
    except (ValueError, OSError, AttributeError):
        return None


def check_report_memory(conn, run_id: str) -> dict:
    # Saved evidence is used only as a rough sizing input, never a data filter.
    total = 0
    for table, column in (('inventory_objects', 'properties_json'), ('rule_results', 'evidence_json')):
        total += int(conn.execute(f'SELECT COALESCE(SUM(LENGTH(CAST({column} AS BLOB))),0) FROM {table} WHERE run_id=?',
                                  (run_id,)).fetchone()[0])
    required = max(256 * 1024 * 1024, total * 4)
    available = available_memory()
    return {'available_bytes': available, 'estimated_required_bytes': required,
            'status': 'unknown' if available is None else 'insufficient' if available < required else 'ok'}
