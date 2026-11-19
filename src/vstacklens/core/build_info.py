"""Read optional build identity without consulting mutable local Git state."""
from __future__ import annotations

import json
from pathlib import Path
import sys


def read_build_info() -> dict:
    if not getattr(sys, 'frozen', False):
        return {'status': 'source', 'commit': None, 'built_at_utc': None}
    path = Path(getattr(sys, '_MEIPASS', '')) / 'vstacklens' / 'tools' / 'build-info.json'
    try:
        value = json.loads(path.read_text(encoding='utf-8-sig'))
        return value if isinstance(value, dict) else {'status': 'unavailable'}
    except (OSError, ValueError):
        return {'status': 'unavailable'}
