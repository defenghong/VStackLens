"""X: formal entry rejects diagnostic arguments before importing the GUI."""
from pathlib import Path
import os
import subprocess
import sys

import pytest


@pytest.mark.parametrize('arguments', ["['--offline-acceptance','missing.json']", "['--offline-acceptance']", "['--offline-acceptance=missing.json']"])
def test_formal_source_entry_rejects_acceptance_before_imports_or_files(tmp_path,arguments):
    env=os.environ.copy()
    env.update(LOCALAPPDATA=str(tmp_path/'local'),APPDATA=str(tmp_path/'roaming'),VSTACKLENS_ACCEPTANCE_BUILD='1')
    code="import runpy,sys;sys.argv=['vstacklens',*"+arguments+"];runpy.run_module('vstacklens.desktop',run_name='__main__')"
    result=subprocess.run([sys.executable,'-c',code],env=env,capture_output=True,timeout=20)
    assert result.returncode==2
    assert not list(tmp_path.rglob('*'))


def test_build_variant_is_explicit_and_formal_excludes_acceptance():
    root=Path(__file__).parents[1]
    entry=(root/'src/vstacklens/desktop/__main__.py').read_text(encoding='utf-8')
    spec=(root/'packaging/pyinstaller/vstacklens-desktop.spec').read_text(encoding='utf-8')
    assert entry.count('ACCEPTANCE_BUILD = False')==1
    assert "os.environ.get('VSTACKLENS_ACCEPTANCE_BUILD') == '1'" in spec
    assert "excludes=[] if acceptance_build else ['vstacklens.desktop.offline_acceptance']" in spec
    assert "Path(workpath) / 'acceptance-entry'" in spec
