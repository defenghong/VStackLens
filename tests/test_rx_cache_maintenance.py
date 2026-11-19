"""Deterministic filesystem clock-skew regression for automatic maintenance."""
import os

import pytest

from vstacklens.application import caliber_cache, paths


@pytest.mark.parametrize('ahead_seconds', [0.001, 0.5, 1.0])
def test_slightly_future_marker_is_recent(monkeypatch, tmp_path, ahead_seconds):
    monkeypatch.setattr(paths, 'app_data_dir', lambda: tmp_path)
    monkeypatch.setattr(caliber_cache.time, 'time', lambda: 1000.0)
    marker = tmp_path / 'cache' / 'caliber' / '.maintenance-timestamp'
    marker.parent.mkdir(parents=True)
    marker.touch()
    os.utime(marker, (1000.0 + ahead_seconds, 1000.0 + ahead_seconds))
    calls = []
    monkeypatch.setattr(caliber_cache, 'enforce_disk_cache_limit', lambda: calls.append(1))
    caliber_cache._schedule_cache_maintenance()
    assert calls == []


@pytest.mark.parametrize('marker_time', [998.0, 940.0, 1002.0])
def test_old_or_substantially_future_marker_is_replaced(monkeypatch, tmp_path, marker_time):
    monkeypatch.setattr(paths, 'app_data_dir', lambda: tmp_path)
    monkeypatch.setattr(caliber_cache.time, 'time', lambda: 1000.0)
    marker = tmp_path / 'cache' / 'caliber' / '.maintenance-timestamp'
    marker.parent.mkdir(parents=True)
    marker.touch()
    os.utime(marker, (marker_time, marker_time))
    calls = []
    monkeypatch.setattr(caliber_cache, 'enforce_disk_cache_limit', lambda: calls.append(1))
    caliber_cache._schedule_cache_maintenance(interval_seconds=1)
    assert calls == [1]
