from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import math
from pathlib import Path

from vstacklens.application.home_cache import home_payload


class Status(str, Enum):
    OK = 'ok'


@dataclass
class Record:
    count: int
    password: str
    state: Status


def test_home_projection_keeps_values_and_redacts_nested_private_fields():
    source = {'value': [0, False, None, 1.25, float('nan'), Path('x'), datetime(2026, 1, 1, tzinfo=timezone.utc)],
              'row': Record(2, 'synthetic-secret', Status.OK), 'archive_metadata': {'x': 1}}
    result = home_payload(source)
    assert result['value'] == [0, False, None, 1.25, None, 'x', '2026-01-01T00:00:00+00:00']
    assert result['row'] == {'count': 2, 'state': 'ok'}
    assert 'archive_metadata' not in result and source['row'].password == 'synthetic-secret'
