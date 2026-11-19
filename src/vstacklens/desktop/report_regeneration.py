"""Shared report regeneration for history and the report center."""
from copy import copy
from pathlib import Path

from vstacklens.application.logging_config import get_logger
from vstacklens.desktop.november_reads import start_read


LOGGER = get_logger(__name__)
MISSING_REPORT = "报告文件已不在原位置（可能被移动或删除）"
FAILED_REPORT = "报告重新生成失败，请稍后重试。"
FORMAT_LABELS = {"html": "HTML", "html_package": "HTML", "docx": "Word", "word": "Word", "pdf": "PDF"}


def _regenerate(service, database, run_id):
    config = service.load_config()
    if Path(config.db_path).expanduser().resolve() != database:
        return {}, "请先保存当前数据库设置，再重新生成。"

    # Freeze the saved database and report directory for this invocation.
    # A settings change in another page must not redirect an in-flight job.
    service = copy(service)
    service.load_config = lambda: config
    call = getattr(service, "regenerate_run_reports", None)
    if call is None:
        return {}, "当前版本暂不能重新生成报告。"
    try:
        paths = call(run_id, formats=None)
        formats = {}
        for kind, path in paths.items():
            label = FORMAT_LABELS.get(str(kind).lower())
            if label and path and Path(path).is_file():
                formats[label] = Path(path)
        if formats:
            return formats, f"已重新生成到 {Path(config.report_output_dir).expanduser().resolve()}"
        LOGGER.warning("Report regeneration did not return any available files")
    except Exception as exc:
        # The backend may live in a different module. The agreed exception
        # class name is also usable when testing with an offline implementation.
        if any(cls.__name__ == "ReportRegenerationUnavailable" for cls in type(exc).__mro__):
            return {}, str(exc)
        LOGGER.exception("Report regeneration failed")
    return {}, FAILED_REPORT


class ReportRegeneration:
    def __init__(self, window):
        self.window = window
        self.active = None
        self.result = None

    def key(self, run_id):
        return (self.window._db_path().resolve(), getattr(self.window, "_database_epoch", 0), run_id)

    def formats(self, run_id):
        if self.result is not None and self.result[0] == self.key(run_id):
            return self.result[1]
        return {}

    def notice(self, run_id):
        key = self.key(run_id)
        if self.active == key:
            return "正在重新生成报告…"
        if self.result is not None and self.result[0] == key:
            return self.result[2]
        return ""

    def _sync_views(self):
        self.window._sync_history_report_actions()
        self.window._sync_report_regeneration()

    def start(self, run_id):
        if not run_id or self.active is not None or self.window._batch_closing:
            return
        key = self.key(run_id)
        self.active = key
        service = self.window.service
        response = None

        def completed(result):
            nonlocal response
            response = result

        def failed(_message):
            LOGGER.warning("Could not read local settings for report regeneration")
            completed(({}, FAILED_REPORT))

        def finished():
            self.active = None
            if self.window._batch_closing:
                return
            if response is not None and key == self.key(run_id):
                formats, notice = response
                self.result = key, formats, notice
                if formats:
                    self.window._refresh_all_data()
                    self.window._modern_report_selected()
            self._sync_views()

        self._sync_views()
        start_read(self.window, lambda: _regenerate(service, key[0], run_id),
                   completed, failed, on_finished=finished)


def report_regeneration(window):
    controller = window.__dict__.get("_report_regeneration")
    if controller is None:
        controller = window._report_regeneration = ReportRegeneration(window)
    return controller
