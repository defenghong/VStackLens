"""Render separately the not-yet-loaded, missing and measured states."""
from PySide6.QtWidgets import QLabel, QWidget, QVBoxLayout

from vstacklens.desktop.home_page import HomePage, datastore_type_label
from vstacklens.desktop.ui_components import Meter, MetricCell, UsageCell


def test_missing_metrics_display_once_without_units_or_a_second_unknown(qt_application_lifetime):
    del qt_application_lifetime
    cell = MetricCell("cpu", "CPU")
    assert cell.value.text() == "" and cell.unit.text() == "" and cell.note.text() == ""
    for missing in (None, "资料不足"):
        cell.set_value(missing, "%", "资料不足")
        assert (cell.value.text(), cell.unit.text(), cell.note.text()) == ("资料不足", "", "")
    cell.set_value(0, "%", "0 / 128 GB")
    assert (cell.value.text(), cell.unit.text(), cell.note.text()) == ("0", "%", "0 / 128 GB")
    assert UsageCell().value.text() == "" and UsageCell(None).value.text() == "资料不足"
    assert Meter("内存").percent.text() == ""
    meter = Meter("内存", None, "资料不足", below="资料不足")
    assert meter.bar.value is None and meter.detail.text() == ""
    assert [w.text() for w in meter.findChildren(QLabel)].count("资料不足") == 1


def test_empty_attention_and_storage_use_saved_data_without_repeated_missing_values(qt_application_lifetime):
    from types import SimpleNamespace

    del qt_application_lifetime
    context = SimpleNamespace(_risk=lambda: None)
    card = HomePage.attention_card_for(context, {"attention": [], "health_label": "评估受限"})
    assert [w.text() for w in card.findChildren(QLabel)] == ["需要注意", "没有需要注意的事项"]
    store = {"object_name": "存储甲", "properties": {"used_percent": 55}}
    body = QWidget()
    context.model = {"stores": [store], "licenses": [{"name": "主机甲", "expiry_date": "资料不足"}]}
    context.sections_box = QVBoxLayout(body)
    context._certificate_card = lambda: HomePage._certificate_card(context)
    HomePage._storage_certificate(context)
    storage = context.storage_box.itemAt(0).widget()
    values = [w.text() for w in storage.findChildren(QLabel)]
    assert "55%" in values and "资料不足" not in values
    licenses = context.storage_box.itemAt(1).widget()
    captions = [w.text() for w in licenses.findChildren(QLabel)]
    assert "授权" in captions and "主机甲" not in captions
    assert [datastore_type_label(value) for value in ("vmfs", "NFS41", "vsan", "vvol")] == [
        "VMFS", "NFS", "vSAN", "vVol"
    ]
