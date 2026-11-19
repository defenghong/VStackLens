from pathlib import Path
from PySide6.QtTest import QTest
from vstacklens.desktop.app import MainWindow
from test_desktop_theme_switch import make_service


def test_new_special_pages_and_single_field_autosave(tmp_path,qt_application_lifetime):
    service=make_service(tmp_path/'profile','light');w=MainWindow(service=service,auth_service=service.theme_test_auth);w.show();qt_application_lifetime.processEvents()
    saved=service.load_config();w.db_path_input.set_path_value(str(tmp_path/'unconfirmed.db'))
    output=tmp_path/'chosen-output';w.default_report_dir_input.set_path_value(str(output));w.default_report_dir_input.editingFinished.emit()
    assert service.load_config().report_output_dir==output
    assert service.load_config().db_path==saved.db_path
    w.db_path_input.set_path_value(str(saved.db_path))
    for module in ('log_analysis','upgrade_compat','license'):
        w.go_to_module(module);qt_application_lifetime.processEvents();QTest.qWait(25)
    assert w._nov_log_page is not None and w._nov_upgrade_table.columnCount()==4
    assert w._nov_upgrade_scope.text()=='全部主机'
    w._begin_exit();qt_application_lifetime.processEvents()


def test_environment_new_dialog_keeps_stable_selection(tmp_path,qt_application_lifetime):
    service=make_service(tmp_path/'profile','light');db=service.load_config().db_path
    identity=service.save_environment_archive(db,name='隔离环境',customer_name='本地客户',address='example.invalid')
    w=MainWindow(service=service,auth_service=service.theme_test_auth);w.show()
    for _ in range(12):qt_application_lifetime.processEvents();QTest.qWait(20)
    w._populate_vcenter_center(service.list_environment_archives(db),{});w._modern_environment_table()
    assert w.environment_table.rowCount()==1
    assert w._selected_environment().environment_id==identity
    w._edit_environment(w._selected_environment());assert w.environment_username_input.isVisible()
    w._hide_environment_editor();w._begin_exit();qt_application_lifetime.processEvents()


def test_path_picker_autosaves_only_selected_field(tmp_path,qt_application_lifetime,monkeypatch):
    from PySide6.QtWidgets import QFileDialog
    service=make_service(tmp_path/'profile','light');w=MainWindow(service=service,auth_service=service.theme_test_auth)
    saved=service.load_config();w.db_path_input.set_path_value(str(tmp_path/'unconfirmed.db'))
    chosen=tmp_path/'chosen';monkeypatch.setattr(QFileDialog,'getExistingDirectory',lambda *a,**k:str(chosen))
    w._choose_default_report_dir()
    assert service.load_config().report_output_dir==chosen
    assert service.load_config().db_path==saved.db_path
    w.db_path_input.set_path_value(str(saved.db_path));w._begin_exit();qt_application_lifetime.processEvents()


def test_current_pages_do_not_show_internal_ids_or_missing_data_jargon(tmp_path,qt_application_lifetime):
    from PySide6.QtWidgets import QLabel,QAbstractButton
    from qt_refresh_utils import wait_for_refresh,wait_for_exit
    from test_desktop_theme_switch import settle_qt
    service=make_service(tmp_path/'profile','light');w=MainWindow(service=service,auth_service=service.theme_test_auth);w.show();wait_for_refresh(w)
    for module in ('dashboard','inspection_center','risk_center','asset_center','history_compare','report_center','vcenter_management','log_analysis','upgrade_compat','settings','license'):
        w.go_to_module(module);settle_qt(qt_application_lifetime)
        texts=[widget.text() for cls in (QLabel,QAbstractButton) for widget in w.findChildren(cls) if widget.isVisibleTo(w)]
        assert not [text for text in texts if any(word in text for word in ('VSL-','999999','未采集','旧口径'))],module
    w._begin_exit();wait_for_exit(w)
