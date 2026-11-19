import json
from pathlib import Path
import pytest
from vstacklens.desktop.offline_acceptance import run


def test_diagnostic_rejects_real_user_profile_before_creating_windows(tmp_path,monkeypatch):
    path=tmp_path/'audit.json';path.write_text('{}',encoding='utf-8')
    monkeypatch.setenv('LOCALAPPDATA',str(Path.home()/'AppData/Local'))
    with pytest.raises(ValueError,match='disposable'):run(path)


def test_diagnostic_rejects_database_outside_its_disposable_profile(tmp_path,monkeypatch):
    path=tmp_path/'audit.json';path.write_text('{}',encoding='utf-8')
    local=tmp_path/'local';folder=local/'VStackLens/config';folder.mkdir(parents=True)
    db=tmp_path/'must-not-write.db';db.write_bytes(b'unchanged')
    (folder/'desktop_config.json').write_text(json.dumps({'db_path':str(db)}),encoding='utf-8')
    monkeypatch.setenv('LOCALAPPDATA',str(local))
    with pytest.raises(ValueError,match='disposable profile'):run(path)
    assert db.read_bytes()==b'unchanged'
