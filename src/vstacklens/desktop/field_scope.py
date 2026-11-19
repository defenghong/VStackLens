"""Desktop-only scope reset and display projections for field acceptance."""
from pathlib import Path
from urllib.parse import urlsplit

def customer_text(value):
    text = str(value or "").strip()
    return "" if text in {"未指定客户", "—"} else text

def address_key(value):
    raw = str(value or "").strip()
    try:
        parsed = urlsplit(raw if "://" in raw else "//" + raw)
        return (parsed.hostname or "").lower(), parsed.port or 443
    except ValueError:
        return None

def sync_upgrade_customer(window):
    address = address_key(window.upgrade_vcenter_input.text())
    matches = [e for e in getattr(window, "_environment_archives", [])
               if getattr(e, "product", "vcenter") == "vcenter" and address and address[0]
               and address_key(e.address) == address]
    selected = next((e for e in matches if e.environment_id == window._inspection_environment_id), None)
    if selected is None and len({e.customer_id for e in matches}) == 1 and matches:
        selected = matches[0]
    source = (address, getattr(selected, "environment_id", None), getattr(selected, "customer_name", ""))
    if source != getattr(window, "_upgrade_customer_source", None):
        window.upgrade_customer_input.setText(customer_text(getattr(selected, "customer_name", "")))
        window._upgrade_customer_source = source

def batch_outcome(item):
    state = item.get("state", "")
    if state in {"failed", "cancelled", "interrupted"}:
        return {"failed":"失败","cancelled":"已取消","interrupted":"已中断"}[state]
    complete = {"complete", "completed", "success"}
    if state in {"completed", "partial_failed", "partial"} and (
        state != "completed" or any(item.get(k) not in complete for k in
            ("collection_state", "analysis_state", "delivery_state"))):
        return "部分完成"
    return ""

def reset_database_views(window):
    current = window._db_path().expanduser().resolve()
    previous = getattr(window, "_database_view_path", None)
    if previous is None:
        last = getattr(window, "_data_refresh_last", None)
        previous = last.db_path if last is not None else current
    window._database_view_path = current
    if previous == current:
        return
    checker = getattr(window, 'plan_tick_worker', None)
    if checker is not None and not (getattr(window, 'plan_worker', None) and window.plan_worker.isRunning()):
        checker.request_retire()
    window._database_epoch = getattr(window, "_database_epoch", 0) + 1
    window._field_bank_rebind = True
    for name in ("_environment_id","_environment_group_key","_inspection_environment_id",
                 "_inspection_group_key","_active_environment_group","_archive_selected_id",
                 "_browse_run_id","_browse_scope","_retired_group_scope","_last_desktop_display_result",
                 "_historical_view"):
        setattr(window, name, None)
    window._environment_groups = ()
    window._environment_archives = []
    window._batch_profiles = []
    window._plan_profiles = []
    window._plans = []
    window._batch_snapshot = None
    window._current_batch_id = None
    window._edit_plan_id = None
    window._nov_plan_creating = True
    window._nov_plan_pending_selection = None
    window._home_data = {}
    window.current_result = None
    window._nov_terminal = None
    if not window._running:
        window._nov_show_standard_form()
    if not (getattr(window, 'log_worker', None) and window.log_worker.isRunning()):
        window.current_log_result = None
        window._batch2_log_state('idle', '等待分析')
        window.log_workspace.set_phase('idle')
    if not (getattr(window, 'upgrade_worker', None) and window.upgrade_worker.isRunning()):
        window.current_upgrade_result = None
        window.upgrade_workspace.set_phase('idle')
    window._clear_target_credentials()
    window.vcenter_input.setReadOnly(False)
    window.vcenter_input.clear()
    window.username_input.clear()
    window.site_input.clear()
    window._inspection_profile_signature = None
    window._previous_inspection_signature = None
    window._inspection_site_source = None
    window.customer_input.clear()
    if hasattr(window, 'upgrade_vcenter_input'):
        window.upgrade_vcenter_input.clear()
        window.upgrade_username_input.clear()
        window.upgrade_password_input.clear()
        window.upgrade_customer_input.clear()
        window._upgrade_customer_source = None
    if hasattr(window, 'log_customer_input'):
        window.log_customer_input.clear()
    window._customer_draft = ""
    window._customer_draft_explicit = False
    for table in (window.batch_targets, window.batch_results, window.plan_list, window.plan_targets,
                  window.plan_results, window._nov_tasks):
        table.blockSignals(True)
        table.setRowCount(0)
        table.blockSignals(False)
    window.batch_empty.show()
    window.batch_start_button.setEnabled(False)
    window.batch_progress.hide()
    window.batch_summary.hide()
    window._nov_batch_results_fold.hide()
    window._nov_plan_results_fold.hide()
    window._nov_delete_button.setEnabled(False)
    for name in ("open_report_button","open_word_button","open_pdf_button","open_dir_button",
                 "open_log_html_button","open_log_word_button","open_log_dir_button",
                 "upgrade_open_html_button"):
        button = getattr(window, name, None)
        if button is not None:button.setEnabled(False)
    for name in ("environment_history_dialog","environment_editor_dialog","risk_detail_dialog","asset_detail_dialog"):
        dialog = getattr(window,name,None)
        if dialog is not None:dialog.hide()
    if not (getattr(window, '_deep_worker', None) and window._deep_worker.isRunning()):
        from PySide6.QtCore import QSignalBlocker
        fields = [window.deep_username, window.deep_password, window.deep_common_username, window.deep_common_password] if hasattr(window, 'deep_common_username') else [window.deep_username, window.deep_password]
        locks = [QSignalBlocker(field) for field in fields]
        for field in fields:field.clear()
        window._deep_base = {'eligible':False, 'reason':'请先完成当前环境的标准巡检', 'hosts':[]}
        window._deep_identity = None
        window._deep_rebuild_hosts()
        del locks
        window._deep_show_form()
    window._deep_result = None
    window._deep_account_cache.clear()
    window._deep_test_fingerprints.clear()
    window.deep_failure_notice.hide()
    window.deep_failure_text.clear()
    window._deep_output.hide()
    window._deep_banner.hide()

def worker_matches_database(window):
    worker = window.sender()
    if worker is None:
        return True
    config = getattr(worker, 'config', None)
    request = getattr(worker, 'request', None)
    path = getattr(config, 'db_path', None) or getattr(request, 'db_path', None) or getattr(worker, '_ui_database_path', None)
    if path is None:
        return True
    allowed = {Path(window._db_path()).expanduser().resolve()}
    compat = getattr(window, '_compat_db_path', None)
    if callable(compat):
        allowed.add(Path(compat()).expanduser().resolve())
    current = Path(path).expanduser().resolve() in allowed
    if not current and getattr(window, 'upgrade_worker', None) is worker:
        _discard_old_upgrade_view(window, worker)
    return current


def _discard_old_upgrade_view(window, worker):
    """Drop stale delivery, but finish its GUI cleanup before enabling rerun."""
    from PySide6.QtCore import QTimer
    window.current_upgrade_result = None
    window.upgrade_workspace.set_phase('idle')
    window.upgrade_stage_label.setText('旧数据库任务已结束')
    window.upgrade_status_label.setText('已切换数据库，旧任务结果未显示。')
    def settled():
        if getattr(window, '_batch_closing', False):
            return
        active = window.upgrade_worker
        if active is worker:
            QTimer.singleShot(10, window, settled)
        elif active is None:
            window.upgrade_start_button.setEnabled(True)
    QTimer.singleShot(0, window, settled)

def database_view(method):
    from functools import wraps
    @wraps(method)
    def current(window, *args, **kwargs):
        if worker_matches_database(window):
            return method(window, *args, **kwargs)
    return current
