"""Read the actual asset-side product records in the shared offline Qt fixture."""
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from qt_refresh_utils import wait_for_refresh


def settle(app=None):
    app = app or QApplication.instance()
    for _ in range(3):
        app.processEvents()
        QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
        QTest.qWait(15)


def open_target(window, target_id, run_id=None):
    window._show_product_results(target_id=target_id, run_id=run_id)
    wait_for_refresh(window)
    settle()
    assert window._active_module == "asset_center"
    assert window._nov_asset_kind == "products"
    assert window._nov_asset_selected["object_key"] == target_id
    panel = window._product_evidence_panel
    assert panel.isVisible()
    if run_id:
        assert window._asset_product_history.currentData() == run_id
    return panel
