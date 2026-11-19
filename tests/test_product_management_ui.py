"""Management-scope and context regressions; saved fixtures only, no network."""
from copy import deepcopy
from pathlib import Path
from qt_refresh_utils import wait_for_refresh

import pytest
from PySide6.QtCore import Qt

from test_product_desktop import product_window, saved_module, choose
from vstacklens.application.integrated_inspection import IntegratedInspectionResult
from vstacklens.products import store
from vstacklens.products.model import new_module, make_check, make_source, finish_module
from vstacklens.products.management_scope import mark_management_scope, scope_label, scoped_checks


def save_management(db, target_id, run_id, product):
    target = next(t for t in store.list_targets(db) if t.target_id == target_id)
    module = mark_management_scope(new_module(target))
    checks = ('nsx.version', 'nsx.services', 'nsx.resources') if product == 'nsx' else ('AVI-A1', 'AVI-A2:services', 'AVI-A3')
    module['checks'] = [make_check(check_id, title, status, values=values,
        sources=[make_source('/saved/ui-management-fixture')], verification='fixture')
        for check_id, title, status, values in zip(checks,
            ('管理版本', '管理服务读取失败', '管理资源资料不足'),
            ('normal', 'permission_denied', 'insufficient_data'),
            ({'version': 'fixture'}, {}, {}))]
    module = finish_module(module)
    store.create_run(db, run_id, [target], '管理范围UI离线样本')
    store.save_module(db, run_id, module); store.finish_run(db, run_id, 'partial')
    return module


@pytest.mark.parametrize('product,key', [('nsx', 'a'), ('avi', 'avi')])
def test_new_management_scope_uses_shared_labels_and_keeps_failed_missing_checks(product_window, product, key):
    from product_result_ui_helpers import open_target

    window, db, ids = product_window
    run_id = "new-manager-ui-" + product
    module = save_management(db, ids[key], run_id, product)
    original = deepcopy(store.load_run(db, run_id))
    panel = open_target(window, ids[key], run_id)
    assert panel.scope.text() == scope_label(product)
    assert panel.table.rowCount() == len(scoped_checks(module)) == 3
    assert {panel.table.item(row, 1).text() for row in range(3)} == {"正常", "权限不足", "资料不足"}
    panel.table.setCurrentCell(2, 0)
    assert panel.selected_title.text() == "管理资源资料不足"
    assert "资料不足" in panel.facts.text()
    assert "insufficient_data" in panel.engineer.toPlainText()
    assert store.load_run(db, run_id) == original


@pytest.mark.parametrize('product,key,business_id', [('nsx', 'a', 'nsx.transport'), ('avi', 'avi', 'AVI-B1')])
def test_unmarked_history_keeps_original_business_checks_and_scope(product_window, product, key, business_id):
    from product_result_ui_helpers import open_target

    window, db, ids = product_window
    target = next(t for t in store.list_targets(db) if t.target_id == ids[key])
    module = new_module(target)
    module["checks"] = [make_check(
        business_id, "历史业务检查原始记录", "attention", values={"old": True},
        sources=[make_source("/saved/history")], verification="fixture",
    )]
    run_id = "old-unmarked-ui-" + product
    store.create_run(db, run_id, [target], "旧历史")
    store.save_module(db, run_id, finish_module(module))
    store.finish_run(db, run_id, "completed")
    original = deepcopy(store.load_run(db, run_id))
    panel = open_target(window, target.target_id, run_id)
    assert panel.table.rowCount() == 1
    assert panel.scope.text() == product.upper() + " · 历史保存范围"
    assert panel.table.item(0, 0).text() == panel.selected_title.text() == "历史业务检查原始记录"
    assert business_id in panel.engineer.toPlainText()
    assert store.load_run(db, run_id) == original


def test_invalid_marked_scope_is_diagnostic_not_a_clean_management_result(product_window, monkeypatch):
    from product_result_ui_helpers import open_target

    window, db, ids = product_window
    run_id = "corrupt-marked-ui"
    save_management(db, ids["a"], run_id, "nsx")
    saved = store.load_run(db, run_id)
    invalid = deepcopy(saved)
    invalid["modules"][0]["checks"].append(make_check(
        "nsx.transport", "不应进入新管理范围的旧业务项", "normal", values={"transport": "UP"},
        sources=[make_source("/offline/corruption")], verification="fixture",
    ))
    original_loader = store.load_run
    monkeypatch.setattr(
        store, "load_run",
        lambda path, identity: deepcopy(invalid) if identity == run_id else original_loader(path, identity),
    )
    panel = open_target(window, ids["a"], run_id)
    assert "范围校验失败" in panel.summary.text() and panel.table.rowCount() == 0
    assert not panel.facts.text() and not panel.selected_title.text()
    assert panel.details.body.isHidden()
    panel.details.toggle.click()
    assert panel.engineer.isVisible()
    detail = panel.engineer.toPlainText()
    assert "范围校验失败" in detail and "检查记录" in detail
    assert "nsx.services" in detail and "permission_denied" in detail and "nsx.transport" in detail
    assert original_loader(db, run_id) == saved


def test_completion_and_report_center_require_registration_plus_current_file(product_window, tmp_path, monkeypatch):
    window, db, ids = product_window
    window._open_standard_inspection()
    run_id = "registered-delivery-ui"
    saved_module(db, ids["a"], run_id)
    folder = tmp_path / "delivery"
    folder.mkdir()
    html, word, pdf = folder / "registered.html", folder / "registered.docx", folder / "failed.pdf"
    html.write_text("synthetic UI fixture", encoding="utf-8")
    word.write_bytes(b"synthetic UI fixture")
    pdf.write_bytes(b"synthetic UI fixture")
    unregistered = folder / "not-registered.html"
    unregistered.write_text("synthetic UI fixture", encoding="utf-8")
    store.save_report(db, run_id, "html", str(html), "success")
    store.save_report(db, run_id, "docx", str(word), "success")
    store.save_report(db, run_id, "pdf", str(pdf), "failed")
    result = IntegratedInspectionResult(
        run_id, unregistered, folder, modules=store.load_run(db, run_id)["modules"],
        state="completed", docx_path=word, pdf_path=pdf,
    )
    window._product_inspection_completed(result)
    wait_for_refresh(window)
    controls = window._nov_report_buttons
    assert controls["HTML"].isEnabled() and controls["Word"].isEnabled()
    assert not controls["PDF"].isEnabled()
    opened = []
    monkeypatch.setattr(window, "_open_path_safe", opened.append)
    controls["HTML"].click()
    controls["Word"].click()
    assert opened == [html, word]
    original_is_file = Path.is_file
    monkeypatch.setattr(Path, "is_file", lambda path: False if path == word else original_is_file(path))
    window._product_inspection_completed(result)
    assert not controls["Word"].isEnabled()
    wait_for_refresh(window)
    window.go_to_module("report_center")
    wait_for_refresh(window)
    item = next(item for item in window._report_items if item.run_id == run_id)
    assert window._report_formats(item) == {"HTML": html}
    assert window._word_report_path_for_item(item) is None
    window._populate_reports([item])
    assert window.open_selected_report_button.isEnabled()
    assert not window.report_word_button.isVisible() and not window.report_pdf_button.isVisible()


def test_report_context_and_history_share_existing_display_label_without_vcenter_result(product_window, tmp_path):
    from product_result_ui_helpers import open_target

    window, db, ids = product_window
    run_id = "context-label-ui"
    save_management(db, ids["avi"], run_id, "avi")
    report = tmp_path / "context.html"
    report.write_text("synthetic UI fixture", encoding="utf-8")
    store.save_report(db, run_id, "html", str(report), "success")
    window._refresh_all_data()
    window.go_to_module("report_center")
    wait_for_refresh(window)
    item = next(item for item in window._report_items if item.run_id == run_id)
    window._populate_reports([item])
    window._report_selection_changed()
    task = window._report_task_label(item)
    assert task == window._short_task(run_id) and task != "编号待确认"
    assert task in window.report_list.item(0, 2).toolTip()
    assert window.report_list.item(0, 1).text() == window._display_report_kind(item) == scope_label("avi")
    panel = open_target(window, ids["avi"], run_id)
    assert task in window._asset_product_history.currentText()
    assert panel.scope.text() == scope_label("avi")


def test_product_context_cannot_override_batch_plan_or_explicit_vcenter_scope(product_window):
    from product_result_ui_helpers import open_target

    window, db, ids = product_window
    window._open_standard_inspection()
    window._select_inspection_environment(ids["vc"])
    wait_for_refresh(window)
    window.password_input.setText("isolated-vcenter-only")
    saved_module(db, ids["a"], "context-priority-ui")
    open_target(window, ids["a"], "context-priority-ui")
    checked = {name: control.isChecked() for name, control in window.product_scope_checks.items()}
    window.go_to_module("inspection_center")
    window._nov_inspection_tabs.setCurrentIndex(2)
    assert window.inspection_pages.currentIndex() == 2 and window.batch_targets.isVisible()
    assert {env.environment_id for env in window._batch_profiles} == {ids["vc"]}
    window._nov_inspection_tabs.setCurrentIndex(3)
    window._nov_new_plan()
    assert window.inspection_pages.currentIndex() == 3 and window._nov_plan_env.isVisible()
    assert {env.environment_id for env in window._plan_profiles} == {ids["vc"]}
    assert window._inspection_environment_id == ids["vc"]
    assert {name: control.isChecked() for name, control in window.product_scope_checks.items()} == checked
    window._nov_inspection_tabs.setCurrentIndex(0)
    window._select_workbench_environment(ids["vc"])
    wait_for_refresh(window)
    assert window._product_scope_target_id is None and window._environment_id == ids["vc"]
    assert window.inspection_environment_combo.currentData() == ids["vc"]
    assert window.password_input.text() == "isolated-vcenter-only"
    window.go_to_module("asset_center")
    wait_for_refresh(window)
    assert ids["vc"] in window._active_environment_group.member_ids
    assert window.environment_tab_buttons[ids["vc"]].isChecked()


def test_same_vcenter_archive_restores_unconfirmed_site_and_readonly_state(product_window):
    window, _, ids = product_window
    window._open_standard_inspection()
    combo = window.inspection_environment_combo
    combo.setCurrentIndex(combo.findData(ids["vc"]))
    wait_for_refresh(window)
    window.customer_input.setText("")
    window.customer_input.textEdited.emit("")
    window.site_input.setText("未确认站点草稿")
    window.password_input.setText("isolated-draft")
    window.product_scope_checks["nsx"].setChecked(True)
    window._nov_choose_product("nsx", ids["a"])
    assert window._inspection_environment_id == ids["vc"]
    assert [t.target_id for t in window._selected_product_targets()] == [ids["a"]]
    assert window.customer_input.text() == "" and not window.customer_input.isReadOnly()
    assert window.site_input.text() == "未确认站点草稿" and not window.site_input.isVisible()
    window.product_scope_checks["nsx"].setChecked(False)
    assert window.product_scope_checks["vcenter"].isChecked()
    assert window.customer_input.text() == "" and not window.customer_input.isReadOnly()
    assert window.site_input.text() == "未确认站点草稿"
    assert window.password_input.text() == "isolated-draft"
