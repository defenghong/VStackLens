from pathlib import Path

from vstacklens.application.artifact_publish import staged_file
from vstacklens.application.artifact_safety import scan_artifacts, scan_receipt_scope


def test_scan_receipt_reuses_only_exact_bytes_and_secret_scope(tmp_path, monkeypatch):
    from vstacklens.application import artifact_safety as safety

    target = tmp_path / 'result.json'
    calls = []
    original = safety._artifact_bytes_text
    def record(*args, **kwargs):
        calls.append(1)
        return original(*args, **kwargs)
    monkeypatch.setattr(safety, '_artifact_bytes_text', record)
    with scan_receipt_scope():
        with staged_file(target, secrets=('hidden-secret',)) as staged:
            staged.write_text('{"data":"safe"}', encoding='utf-8')
        assert len(calls) == 1
        assert not scan_artifacts([target], secrets=('hidden-secret',), customer_copy=False)
        assert len(calls) == 1
        target.write_text('{"password":"bad-secret"}', encoding='utf-8')
        assert scan_artifacts([target], secrets=('hidden-secret',), customer_copy=False)
        assert len(calls) == 2


def test_memory_preflight_never_treats_unknown_as_zero(tmp_path, monkeypatch):
    import sqlite3
    from vstacklens.application import report_memory
    from vstacklens.db.connection import init_db
    path = tmp_path / 'db.sqlite'
    init_db(path)
    with sqlite3.connect(path) as conn:
        monkeypatch.setattr(report_memory, 'available_memory', lambda: None)
        assert report_memory.check_report_memory(conn, 'missing')['status'] == 'unknown'
        monkeypatch.setattr(report_memory, 'available_memory', lambda: 1)
        assert report_memory.check_report_memory(conn, 'missing')['status'] == 'insufficient'


def test_native_word_scan_receipt_moves_only_with_verified_output_bytes(tmp_path, monkeypatch):
    import json
    import subprocess
    from docx import Document
    from vstacklens.application import artifact_safety as safety
    from vstacklens.reports import word_toc

    path = tmp_path / 'report.docx'
    document = Document()
    document.add_paragraph('Synthetic report')
    document.save(path)
    monkeypatch.delenv('VSTACKLENS_WORD_TOC_MODE', raising=False)
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(word_toc, '_cleanup_owned', lambda state: True)
    def run(command, **kwargs):
        state = Path(command[command.index('-StatePath') + 1])
        state.write_text(json.dumps({'status': 'updated', 'owned': False}), encoding='utf-8')
        return subprocess.CompletedProcess(command, 0)
    monkeypatch.setattr(word_toc.subprocess, 'run', run)
    actual_worker = safety._run_scan_worker
    calls = []
    def worker(*args, **kwargs):
        calls.append(1)
        return actual_worker(*args, **kwargs)
    monkeypatch.setattr(safety, '_run_scan_worker', worker)

    with safety.scan_receipt_scope():
        assert word_toc.update_word_toc(path)['mode'] == 'native_word'
        assert len(calls) == 1
        safety.ensure_artifacts_safe([path])
        assert len(calls) == 1
        path.write_bytes(path.read_bytes() + b'\n')
        safety.ensure_artifacts_safe([path])
        assert len(calls) == 2
