"""Product filter conclusions use saved judgments and preserve a zero-match choice."""
from copy import deepcopy

import pytest

from product_result_ui_helpers import open_target, settle
from test_product_desktop import product_window, saved_module
from vstacklens.products import store


@pytest.mark.parametrize("saved_state,raw_status,caption", [
    ("passed", "collection_failed", "通过"),
    ("problem", "normal", "需要关注"),
    ("insufficient", "normal", "资料不足"),
])
def test_saved_conclusion_filters_the_displayed_judgment_not_raw_collection_status(
    product_window, saved_state, raw_status, caption, monkeypatch,
):
    window, db, ids = product_window
    run_id = "uf02-saved-" + saved_state
    saved_module(db, ids["a"], run_id, status=raw_status)
    module = store.load_run(db, run_id)["modules"][0]
    module["checks"][0]["risk_assessment"] = {"state": saved_state}
    store.save_module(db, run_id, module)
    original = deepcopy(store.load_run(db, run_id))
    panel = open_target(window, ids["a"], run_id)

    assert panel.table.rowCount() == 1
    assert panel.table.item(0, 1).text() == caption
    match = panel.status_filter.findData(saved_state)
    assert match >= 0
    panel.status_filter.setCurrentIndex(match)
    settle()
    assert panel.table.rowCount() == 1
    assert panel.table.item(0, 1).text() == caption

    zero = panel.status_filter.findData(raw_status)
    assert zero >= 0
    panel.status_filter.setCurrentIndex(zero)
    settle()
    assert panel.status_filter.currentData() == raw_status
    assert panel.table.rowCount() == 0
    assert panel.empty.isVisible()
    assert not panel.selected_title.text() and not panel.facts.text()
    assert not panel.engineer.toPlainText()
    assert not panel.details.isVisible()

    # A coalesced refresh does not remove the still-visible evidence panel.
    with monkeypatch.context() as patch:
        patch.setattr(window, "_desktop_refresh_request", lambda: object())
        patch.setattr(window, "_refresh_all_data", lambda: None)
        window._show_product_results(target_id=ids["a"], run_id=run_id)
        assert window._product_evidence_panel is panel and panel.isVisible()

    # A refresh/reopen must not turn the zero-match choice back into "all".
    restored = open_target(window, ids["a"], run_id)
    assert restored.status_filter.currentData() == raw_status
    assert restored.table.rowCount() == 0 and restored.empty.isVisible()
    assert not restored.selected_title.text() and not restored.facts.text()
    assert not restored.engineer.toPlainText()
    restored.status_filter.setCurrentIndex(0)
    settle()
    assert restored.table.rowCount() == 1 and not restored.empty.isVisible()
    assert restored.table.item(0, 1).text() == caption
    assert store.load_run(db, run_id) == original
