"""Unusable model keys must never prevent startup or erase the old ciphertext."""
from dataclasses import replace
import json

import pytest

from vstacklens.application.inspection_service import DesktopInspectionConfig, InspectionService, ModelConfigProfile
from vstacklens.application import secret_storage


def write_config(path, profiles):
    original = json.dumps({'model_config_profiles': profiles}, ensure_ascii=False, indent=2)
    path.write_text(original, encoding='utf-8')
    return original


def service_for(path):
    service = InspectionService.__new__(InspectionService)
    service.config_path = path
    return service


def key_backend(monkeypatch, *, unlocked=False):
    def unprotect(value):
        if value == 'old-locked' and not unlocked:
            raise secret_storage.SecretProtectionError('synthetic failure without secrets')
        return {'old-locked': 'old-key', 'old-valid': 'valid-key'}.get(value, value.removeprefix('new:'))
    monkeypatch.setattr(secret_storage, 'unprotect_secret', unprotect)
    monkeypatch.setattr(secret_storage, 'protect_secret', lambda value: 'new:' + value if value else '')


def test_unreadable_key_preserves_original_across_load_and_unrelated_save(tmp_path, monkeypatch, caplog):
    key_backend(monkeypatch)
    path = tmp_path / 'desktop.json'
    original = write_config(path, [{'profile_id': 'locked', 'api_key_protected': 'old-locked'},
                                   {'profile_id': 'valid', 'api_key_protected': 'old-valid'}])
    service = service_for(path)
    # Exercise the automatic rulepack-repair path without writing back the file.
    monkeypatch.setattr(service, '_repair_missing_rulepack_path', lambda config: replace(config, report_title='repaired'))
    loaded = service.load_config()
    assert path.read_text(encoding='utf-8') == original
    locked, valid = loaded.model_config_profiles
    assert locked.api_key == '' and locked.api_key_needs_reentry
    assert locked.normalized().api_key_needs_reentry
    assert valid.api_key == 'valid-key' and not valid.api_key_needs_reentry
    assert 'old-locked' not in caplog.text and 'valid-key' not in caplog.text

    # Existing UI code can reconstruct profiles without carrying the new flag.
    rebuilt = DesktopInspectionConfig(model_config_profiles=[
        ModelConfigProfile(profile_id='locked', api_key=''),
        ModelConfigProfile(profile_id='valid', api_key='valid-key'),
    ])
    service.save_config(rebuilt)
    saved = json.loads(path.read_text(encoding='utf-8'))
    assert saved['model_config_profiles'][0]['api_key_protected'] == 'old-locked'
    assert 'api_key_needs_reentry' not in saved['model_config_profiles'][0]
    key_backend(monkeypatch, unlocked=True)
    restored = service.load_config().model_config_profiles[0]
    assert restored.api_key == 'old-key' and not restored.api_key_needs_reentry


def test_new_key_replaces_only_the_corresponding_unreadable_ciphertext(tmp_path, monkeypatch):
    key_backend(monkeypatch)
    path = tmp_path / 'desktop.json'
    write_config(path, [{'profile_id': 'locked', 'api_key_protected': 'old-locked'},
                        {'profile_id': 'other', 'api_key_protected': 'old-locked'}])
    service = service_for(path)
    config = service.load_config()
    config.model_config_profiles[0].api_key = 'replacement-key'
    service.save_config(config)
    saved = json.loads(path.read_text(encoding='utf-8'))['model_config_profiles']
    assert saved[0]['api_key_protected'] == 'new:replacement-key'
    assert saved[1]['api_key_protected'] == 'old-locked'


@pytest.mark.parametrize('profile', [
    {'profile_id': 'bad', 'api_key': {'unexpected': 'synthetic-legacy'}},
    {'profile_id': 'bad', 'api_key': 0},
    {'profile_id': 'bad', 'api_key': 'synthetic-legacy', 'api_key_protected': 'old-valid'},
    {'profile_id': 'bad', 'api_key_protected': ['invalid-protected-format']},
])
def test_legacy_conflicts_or_invalid_formats_do_not_mutate_file_or_prevent_loading(tmp_path, monkeypatch, caplog, profile):
    key_backend(monkeypatch)
    path = tmp_path / 'desktop.json'
    original = write_config(path, [profile])
    loaded = service_for(path).load_config()
    assert path.read_text(encoding='utf-8') == original
    assert loaded.model_config_profiles[0].api_key == ''
    assert loaded.model_config_profiles[0].api_key_needs_reentry
    assert 'synthetic-legacy' not in caplog.text and 'old-valid' not in caplog.text


def test_ambiguous_or_omitted_unreadable_profiles_are_not_deleted(tmp_path, monkeypatch):
    key_backend(monkeypatch)
    path = tmp_path / 'desktop.json'
    original = write_config(path, [{'profile_id': 'same', 'api_key_protected': 'old-locked'},
                                   {'profile_id': 'same', 'api_key_protected': 'old-valid'}])
    service = service_for(path)
    with pytest.raises(secret_storage.SecretProtectionError):
        service.save_config(DesktopInspectionConfig(model_config_profiles=[ModelConfigProfile(profile_id='same')]))
    assert path.read_text(encoding='utf-8') == original
    service.save_config(DesktopInspectionConfig(model_config_profiles=[]))
    saved = json.loads(path.read_text(encoding='utf-8'))['model_config_profiles']
    assert any(item.get('api_key_protected') == 'old-locked' for item in saved)


def test_one_legacy_conflict_keeps_all_source_fields_and_isolates_other_profiles(tmp_path, monkeypatch):
    key_backend(monkeypatch)
    path = tmp_path / 'desktop.json'
    original = write_config(path, [
        {'profile_id': 'bad', 'api_key': 'legacy-conflict', 'api_key_protected': 'old-valid'},
        {'profile_id': 'legacy-valid', 'api_key': 'legacy-good'},
        {'profile_id': 'protected-valid', 'api_key_protected': 'old-valid'},
    ])
    service = service_for(path)
    loaded = service.load_config()
    assert path.read_text(encoding='utf-8') == original
    assert [(item.api_key, item.api_key_needs_reentry) for item in loaded.model_config_profiles] == [
        ('', True), ('legacy-good', False), ('valid-key', False)]
    service.save_config(loaded)
    rows = json.loads(path.read_text(encoding='utf-8'))['model_config_profiles']
    assert rows[0]['api_key'] == 'legacy-conflict' and rows[0]['api_key_protected'] == 'old-valid'
    assert rows[1]['api_key_protected'] == 'new:legacy-good' and 'api_key' not in rows[1]
    assert rows[2]['api_key_protected'] == 'new:valid-key'
