"""Verify runtime archives include Windows hidden files and reject overwrites."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import zipfile

import pytest


@pytest.mark.skipif(os.name != 'nt' or shutil.which('pwsh') is None,
                    reason='Windows and PowerShell 7 are required')
def test_runtime_archive_includes_hidden_files_and_cannot_overwrite(tmp_path):
    root = tmp_path / 'project'
    packaging = root / 'packaging'
    packaging.mkdir(parents=True)
    source = Path(__file__).resolve().parents[1] / 'packaging' / 'archive_runtime.ps1'
    shutil.copyfile(source, packaging / source.name)
    (packaging / 'constraints-windows.txt').write_text('example==1.0\n', encoding='utf-8')
    collector = root / '.tools' / 'collector-runtime'
    typst = root / '.tools' / 'typst'
    hidden = collector / 'modules' / 'example' / 'PSGetModuleInfo.xml'
    hidden.parent.mkdir(parents=True)
    hidden.write_bytes(b'hidden module metadata')
    (collector / 'visible.txt').write_bytes(b'visible runtime')
    typst.mkdir(parents=True)
    (typst / 'typst.exe').write_bytes(b'synthetic executable')
    kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel32.SetFileAttributesW.argtypes = (ctypes.c_wchar_p, ctypes.c_uint32)
    kernel32.SetFileAttributesW.restype = ctypes.c_int
    assert kernel32.SetFileAttributesW(str(hidden), 0x2), ctypes.get_last_error()

    destination = tmp_path / 'archive'
    command = [shutil.which('pwsh'), '-NoProfile', '-NonInteractive', '-File',
               str(packaging / source.name), '-Destination', str(destination)]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    manifest = json.loads((destination / 'runtime-manifest.json').read_text(encoding='utf-8-sig'))
    zip_path = destination / 'runtime.zip'
    before = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    assert before == manifest['archive_sha256']
    expected = {f"{entry['root']}/{entry['path']}": entry for entry in manifest['files']}
    hidden_name = 'collector-runtime/modules/example/PSGetModuleInfo.xml'
    assert hidden_name in expected
    with zipfile.ZipFile(zip_path) as package:
        assert set(package.namelist()) == set(expected)
        assert package.read(hidden_name) == b'hidden module metadata'
        for name, entry in expected.items():
            data = package.read(name)
            assert len(data) == entry['size']
            assert hashlib.sha256(data).hexdigest() == entry['sha256']

    retry = subprocess.run(command, capture_output=True, text=True, timeout=60)
    assert retry.returncode != 0
    assert hashlib.sha256(zip_path.read_bytes()).hexdigest() == before
