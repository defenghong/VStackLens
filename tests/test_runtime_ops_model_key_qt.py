"""Real Qt startup with an unreadable synthetic model key."""
import json

import pytest
from test_desktop_theme_switch import _app, _close_window, _window, make_service
from vstacklens.application.secret_storage import protect_secret


@pytest.mark.parametrize('case', ('unreadable', 'legacy_invalid', 'legacy_conflict'))
def test_main_window_starts_with_unreadable_model_key(tmp_path, case):
    app = _app()
    service = make_service(tmp_path)
    payload = json.loads(service.config_path.read_text(encoding='utf-8'))
    item = payload['model_config_profiles'][0]
    item['api_key_protected'] = 'QUJDREVGR0g='
    if case == 'legacy_invalid':
        item['api_key'] = {'invalid': 'synthetic'}
    elif case == 'legacy_conflict':
        item['api_key_protected'] = protect_secret('synthetic-original')
        item['api_key'] = 'synthetic-conflict'
    service.config_path.write_text(json.dumps(payload, ensure_ascii=False), encoding='utf-8')
    original = service.config_path.read_bytes()
    window = _window(service)
    try:
        window.show()
        app.processEvents()
        assert window.isVisible()
        profile = service.load_config().model_config_profiles[0]
        assert profile.api_key == '' and profile.api_key_needs_reentry
        assert service.config_path.read_bytes() == original
    finally:
        _close_window(window)
