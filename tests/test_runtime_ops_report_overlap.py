"""Overlapping native Word wait must keep PDF private until the PDF stage."""
from pathlib import Path
import threading

import pymupdf
import pytest
from test_standard_progress_completion import synthetic_run

from vstacklens.application import artifact_safety as safety
from vstacklens.application import inspection_runner as runner_module
from vstacklens.application import report_memory, report_overlap
from vstacklens.application.report_overlap import prepare_pdf_during_word
from vstacklens.reports import word_toc
from vstacklens.reports.word_toc import _notify_native_word_wait


def make_pdf(path, text='Synthetic health report'):
    with pymupdf.open() as document:
        document.new_page().insert_text((40, 50), text)
        document.save(path)
    return path


@pytest.mark.parametrize('physical,available,expected', [
    (None, 8 * 1024**3, False), (1024**3, 8 * 1024**3, False),
    (8 * 1024**3, None, False), (8 * 1024**3, 8 * 1024**3, True),
])
def test_overlap_requires_sufficient_known_physical_and_commit_memory(monkeypatch, physical, available, expected):
    monkeypatch.setattr(report_overlap, 'physical_available_memory', lambda: physical)
    assert report_overlap.has_overlap_memory({'available_bytes': available,
                                               'estimated_required_bytes': 256 * 1024**2}) is expected


def test_pdf_is_prepared_while_word_waits_but_published_only_on_request(tmp_path):
    destination = tmp_path / 'report.pdf'
    pdf_started = threading.Event()
    def word():
        _notify_native_word_wait()
        assert pdf_started.wait(10)
        return 'word complete'
    def pdf(path):
        assert not destination.exists()
        pdf_started.set()
        return make_pdf(path)
    with safety.scan_receipt_scope():
        with prepare_pdf_during_word(word, pdf, destination) as job:
            future, prepared = job
            assert future.result(timeout=10) == 'word complete'
            assert prepared.attempted and prepared.path.is_file()
            assert not destination.exists()
            assert prepared.publish(destination) == destination
            assert destination.is_file()
    assert not list(tmp_path.glob('.vsl-pdf-overlap-*'))


def test_no_native_word_signal_leaves_pdf_to_the_normal_stage(tmp_path):
    calls = []
    with prepare_pdf_during_word(lambda: 'word complete', lambda path: calls.append(path), tmp_path / 'report.pdf') as job:
        future, prepared = job
        assert future.result(timeout=10) == 'word complete'
        assert not prepared.attempted and not calls


def test_word_cancellation_cleans_private_pdf_without_publishing(tmp_path):
    class Cancelled(Exception):
        pass
    destination = tmp_path / 'report.pdf'
    pdf_done = threading.Event()
    def word():
        _notify_native_word_wait()
        assert pdf_done.wait(10)
        raise Cancelled('synthetic cancellation')
    def pdf(path):
        result = make_pdf(path)
        pdf_done.set()
        return result
    with pytest.raises(Cancelled):
        with prepare_pdf_during_word(word, pdf, destination) as job:
            future, prepared = job
            assert prepared.attempted
            future.result(timeout=10)
    assert not destination.exists()
    assert not list(tmp_path.glob('.vsl-pdf-overlap-*'))


def test_pdf_failure_and_competing_destination_are_never_silenced(tmp_path):
    ready = threading.Event()
    def word():
        _notify_native_word_wait()
        assert ready.wait(10)
        return 'word complete'
    def failing_pdf(path):
        ready.set()
        raise OSError('synthetic PDF failure')
    destination = tmp_path / 'report.pdf'
    with prepare_pdf_during_word(word, failing_pdf, destination) as job:
        future, prepared = job
        assert future.result(timeout=10) == 'word complete'
        with pytest.raises(OSError, match='synthetic PDF failure'):
            prepared.publish(destination)
    assert not destination.exists()

    ready.clear()
    def pdf(path):
        result = make_pdf(path)
        ready.set()
        return result
    with prepare_pdf_during_word(word, pdf, destination) as job:
        future, prepared = job
        future.result(timeout=10)
        destination.write_bytes(b'existing user file')
        with pytest.raises(FileExistsError):
            prepared.publish(destination)
        assert destination.read_bytes() == b'existing user file'


def test_prepared_pdf_still_requires_safety_scan(tmp_path):
    ready = threading.Event()
    def word():
        _notify_native_word_wait()
        assert ready.wait(10)
    def pdf(path):
        result = make_pdf(path, 'password=synthetic-credential')
        ready.set()
        return result
    destination = tmp_path / 'report.pdf'
    with prepare_pdf_during_word(word, pdf, destination) as job:
        future, prepared = job
        future.result(timeout=10)
        with pytest.raises(safety.UnsafeArtifactError):
            prepared.publish(destination)
    assert not destination.exists()


@pytest.mark.parametrize('cancel_during_word', (False, True))
def test_runner_preserves_stages_and_cancellation_while_preparing_pdf(synthetic_run, monkeypatch, tmp_path, cancel_during_word):
    state = synthetic_run
    started = threading.Event()
    monkeypatch.delenv('VSTACKLENS_WORD_TOC_MODE', raising=False)
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(report_memory, 'check_report_memory', lambda *args: {
        'status': 'ok', 'available_bytes': 8 * 1024**3, 'estimated_required_bytes': 256 * 1024**2})
    monkeypatch.setattr(report_overlap, 'physical_available_memory', lambda: 8 * 1024**3)
    def word(self, report, output, **kwargs):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b'synthetic word')
        _notify_native_word_wait()
        assert started.wait(10)
        if cancel_during_word:
            state.cancel = True
        return output, 'docx', 'Synthetic Word'
    def pdf(self, report, output, **kwargs):
        assert '.vsl-pdf-overlap-' in str(output.parent)
        started.set()
        return make_pdf(output)
    monkeypatch.setattr(runner_module.ReportExportEngine, 'render', word)
    monkeypatch.setattr(runner_module.PdfReportEngine, 'render', pdf)
    progress = lambda stage, percent: state.events.append((stage, percent))
    if cancel_during_word:
        with pytest.raises(runner_module.RunnerCancelledError):
            state.runner.run_vcenter(state.request, progress=progress, cancel_requested=lambda: state.cancel)
        assert not list(tmp_path.glob('reports/**/report.pdf'))
        assert not any(stage == 'success' for stage, _ in state.events)
    else:
        result = state.runner.run_vcenter(state.request, progress=progress, cancel_requested=lambda: state.cancel)
        assert result.pdf_path.is_file() and result.docx_path.is_file()
        stages = [stage for stage, _ in state.events]
        assert stages.index('reporting_word') < stages.index('reporting_pdf') < stages.index('scanning_reports')
    assert not list(tmp_path.glob('reports/**/.vsl-pdf-overlap-*'))


@pytest.mark.parametrize('failure', ('word_error', 'word_cancel', 'pdf_error', 'pdf_cancel'))
def test_runner_preserves_independent_failures_and_discards_cancelled_pdf(synthetic_run, monkeypatch, tmp_path, failure):
    state = synthetic_run
    pdf_started = threading.Event()
    monkeypatch.delenv('VSTACKLENS_WORD_TOC_MODE', raising=False)
    monkeypatch.setattr(word_toc, 'word_executable', lambda: Path('synthetic-WINWORD.EXE'))
    monkeypatch.setattr(report_memory, 'check_report_memory', lambda *args: {
        'status': 'ok', 'available_bytes': 8 * 1024**3, 'estimated_required_bytes': 256 * 1024**2})
    monkeypatch.setattr(report_overlap, 'physical_available_memory', lambda: 8 * 1024**3)
    def word(self, report, output, **kwargs):
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(b'synthetic word')
        _notify_native_word_wait()
        assert pdf_started.wait(10)
        if failure == 'word_error':
            raise OSError('synthetic Word failure')
        if failure == 'word_cancel':
            raise runner_module.RunnerCancelledError('synthetic Word cancellation')
        return output, 'docx', 'Synthetic Word'
    def pdf(self, report, output, **kwargs):
        pdf_started.set()
        if failure == 'pdf_error':
            raise OSError('synthetic PDF failure')
        if failure == 'pdf_cancel':
            raise runner_module.RunnerCancelledError('synthetic PDF cancellation')
        return make_pdf(output)
    monkeypatch.setattr(runner_module.ReportExportEngine, 'render', word)
    monkeypatch.setattr(runner_module.PdfReportEngine, 'render', pdf)
    progress = lambda stage, percent: state.events.append((stage, percent))
    if failure.endswith('_cancel'):
        with pytest.raises(runner_module.RunnerCancelledError):
            state.runner.run_vcenter(state.request, progress=progress)
        assert not list(tmp_path.glob('reports/**/report.pdf'))
        assert not any(stage == 'success' for stage, _ in state.events)
    else:
        result = state.runner.run_vcenter(state.request, progress=progress)
        if failure == 'word_error':
            assert result.docx_path is None and result.docx_error
            assert result.pdf_path.is_file() and not result.pdf_error
        else:
            assert result.docx_path.is_file() and not result.docx_error
            assert result.pdf_path is None and result.pdf_error
    assert not list(tmp_path.glob('reports/**/.vsl-pdf-overlap-*'))
