"""Selected target evidence inside the asset detail, including historical diagnoses."""
from __future__ import annotations

import json

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QHeaderView, QPlainTextEdit, QSizePolicy, QVBoxLayout, QWidget

from vstacklens.desktop.environment_archive import project_product_target_run
from vstacklens.desktop.home_page import row, table_for, table_height
from vstacklens.desktop.layout3a import FoldSection
from vstacklens.desktop.presentation import local_time, ui_text
from vstacklens.desktop.product_inspection import STATUS_NAMES, product_result_name, verification_label
from vstacklens.desktop.product_presentation import SAVED_STATUS_LABELS, check_presentation
from vstacklens.desktop.ui_components import label
from vstacklens.desktop.widgets import NoWheelComboBox
from vstacklens.products.customer_values import customer_product_values
from vstacklens.products.management_scope import module_scope, scoped_checks
from vstacklens.reports.customer_names import hide_rule_ids


def _diagnostic(value):
    return hide_rule_ids(json.dumps(customer_product_values(value), ensure_ascii=False, indent=2))


def target_evidence(run, target_id, product, *, customer_id=""):
    """Keep immutable frozen records isolated; invalid marked modules have no public checks."""
    modules = [m for m in run.get("modules", []) if m.get("target_id") == target_id]
    snapshots = [t for t in run.get("targets", []) if t.get("target_id") == target_id]
    snapshot = snapshots[0] if len(snapshots) == 1 else {}
    summary = project_product_target_run(
        run, target_id, product=product, customer_id=customer_id or snapshot.get("customer_id", ""),
    )
    result = {
        "snapshot": snapshot, "scope": product.upper(), "summary": summary, "module": {},
        "checks": (), "error": "", "engineer": "",
    }
    if len(modules) != 1 or len(snapshots) != 1:
        result["error"] = "目标检查记录不足"
        result["engineer"] = summary["detail_text"]
        return result
    module = modules[0]
    if snapshot.get("product") != product or module.get("product") != product:
        result["error"] = "目标身份记录不一致"
        result["engineer"] = summary["detail_text"]
        return result
    expected_customer = customer_id or snapshot.get("customer_id")
    identity_ok = (
        snapshot.get("customer_id") == expected_customer
        and module.get("customer_id", expected_customer) == expected_customer
        and run.get("customer_id", expected_customer) == expected_customer
    )
    if not identity_ok:
        result["snapshot"] = {}
        result["error"] = "客户归属记录不一致"
        result["engineer"] = summary["detail_text"]
        return result
    if summary["collection_state"] == "conflict" or summary["analysis_state"] == "conflict":
        result["error"] = "目标阶段记录不一致"
        result["engineer"] = summary["detail_text"]
        return result
    try:
        scope = module_scope(module)
        result["checks"] = scoped_checks(module)
    except ValueError as exc:
        result["error"] = "范围校验失败"
        result["engineer"] = f"范围校验失败：{exc}\n检查记录：\n" + _diagnostic(module.get("checks", []))
        return result
    result["module"] = module
    result["scope"] = scope.label if scope is not None else product_result_name(module) + " · 历史保存范围"
    return result


def risk_product_checks(module):
    try:
        checks = scoped_checks(module)
        if not any('risk_assessment' in check for check in checks):
            return checks
        from vstacklens.products.risk_summary import product_risk_view
        from vstacklens.products.customer_text import client_text
        risk = product_risk_view([module])
        graded = [{**obj['source_check'], 'title': client_text(obj['title']), 'risk_level': obj['level'], 'status': 'abnormal',
                   'object_id': obj['object_id'], 'object_name': obj['object_name'],
                   'summary': '；'.join(f['fact'] for f in obj['facts']),
                   'saved_risk_facts': obj['facts']} for obj in risk['objects']]
        gaps = [{**check, 'status': 'insufficient_data'} for check in checks
                if check.get('risk_assessment', {}).get('state') == 'insufficient']
        return tuple([*graded, *gaps])
    except ValueError:
        return ({
            "title": "产品检查范围待核对", "status": "insufficient_data",
            "summary": "范围校验失败", "recommendation": "查看该目标的工程师详细记录。",
        },)


def public_label(value="", role="body"):
    control = label(value, role)
    control.setWordWrap(True)
    control.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
    control.setTextInteractionFlags(Qt.TextSelectableByMouse | Qt.TextSelectableByKeyboard)
    return control


class ProductEvidencePanel(QWidget):
    """The outer asset scroll area owns reading position; this table has no nested scrollbar."""

    def __init__(self, window, view, state):
        super().__init__()
        self.setObjectName("plainSurface")
        self.view = view
        self.state = state
        self.scroll_restored = False
        self._restore_bar = None
        self._filtered = []
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        self.scope = public_label(view["scope"], "card")
        layout.addWidget(self.scope)
        summary = view["summary"]
        self.summary = public_label(view["error"] or (summary["result_text"] + " · " + summary["report_text"]))
        layout.addWidget(self.summary)
        self.status_filter = NoWheelComboBox()
        self.status_filter.addItem("全部结论", None)
        # Keep zero-match conclusions selectable. Removing them makes a saved
        # filter fall back to "all", so unrelated rows and details reappear.
        for key, title in {**SAVED_STATUS_LABELS, **STATUS_NAMES}.items():
            self.status_filter.addItem(title, key)
        self.status_filter.setCurrentIndex(max(0, self.status_filter.findData(state.get("filter"))))
        self.status_filter.setVisible(bool(view["checks"]))
        layout.addWidget(self.status_filter)
        self.table = table_for(window, ["检查项", "结论", "验证层级"])
        self.table.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.table.horizontalHeader().setStretchLastSection(False)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        layout.addWidget(self.table)
        self.empty = public_label("没有匹配的检查记录", "muted")
        layout.addWidget(self.empty)
        self.selected_title = public_label("", "card")
        self.facts = public_label("")
        layout.addWidget(self.selected_title)
        layout.addWidget(self.facts)
        self.engineer = QPlainTextEdit()
        self.engineer.setReadOnly(True)
        self.engineer.setMaximumHeight(180)
        self.details = FoldSection("工程师详细记录", self.engineer)
        layout.addWidget(self.details)
        self.table.currentCellChanged.connect(self._selected)
        self.status_filter.currentIndexChanged.connect(self._populate)
        self._populate()
        if state.get("expanded") and not self.details.isHidden():
            self.details.toggle.click()

    def _populate(self, *_args):
        status = self.status_filter.currentData()
        self.state["filter"] = status
        original = self.state.get("check")
        self._filtered = [(index, check) for index, check in enumerate(self.view["checks"])
                          if status is None or check_presentation(check)["key"] == status]
        blocked = self.table.blockSignals(True)
        try:
            self.table.setRowCount(0)
            selected = 0
            for index, check in self._filtered:
                title = check_presentation(check)["title"]
                caption = check_presentation(check)["label"]
                verification = verification_label(check.get("verification"))
                current = row(self.table, [title, caption, verification], index)
                if index == original:
                    selected = current
            if self._filtered:
                self.table.setCurrentCell(selected, 0)
        finally:
            self.table.blockSignals(blocked)
        table_height(self.table)
        self.table.setVisible(bool(self._filtered))
        self.empty.setVisible(not self._filtered and not self.view["error"])
        self._selected()

    def _selected(self, *_args):
        selected = self.table.currentRow()
        if not 0 <= selected < len(self._filtered):
            self.selected_title.clear()
            self.facts.clear()
            self.selected_title.hide()
            self.facts.hide()
            self.engineer.setPlainText(self.view["engineer"])
            self.details.setVisible(bool(self.view["engineer"]))
            return
        index, check = self._filtered[selected]
        self.state["check"] = index
        self.selected_title.setText(check_presentation(check)["title"])
        self.selected_title.show()
        presentation = check_presentation(check)
        facts = [presentation["label"]]
        displayed = {**check, "summary": presentation["fact"]}
        for field, title in (("object_name", "对象"), ("summary", "当前情况"), ("recommendation", "建议")):
            if displayed.get(field):
                facts.append(title + "：" + ui_text(displayed[field]))
        stamp = check.get("collected_at") or self.view["module"].get("completed_at")
        if stamp:
            facts.append("采集时间：" + local_time(stamp))
        self.facts.setText("\n".join(facts))
        self.facts.show()
        module = self.view["module"]
        details = {
            "目标": module.get("target_name"), "检查记录": check, "当次执行": self.view["summary"]["detail_text"],
            "错误": module.get("errors", []), "原生告警": module.get("native_alerts", []),
        }
        self.engineer.setPlainText(_diagnostic(details))
        self.details.show()

    def restore_position(self, bar):
        self._restore_bar = bar
        self._desired_scroll = self.state.get("scroll", 0)
        bar.rangeChanged.connect(self._restore_position)
        bar.actionTriggered.connect(self._accept_position)
        QTimer.singleShot(0, self, self._restore_position)

    def _restore_position(self, *_args):
        bar = self._restore_bar
        if bar is None:
            return
        bar.setValue(min(self._desired_scroll, bar.maximum()))
        if bar.maximum() >= self._desired_scroll:
            self._accept_position()

    def _accept_position(self, *_args):
        self.scroll_restored = True
        self._stop_restore()

    def _stop_restore(self):
        bar = self._restore_bar
        if bar is not None:
            self._restore_bar = None
            bar.rangeChanged.disconnect(self._restore_position)
            bar.actionTriggered.disconnect(self._accept_position)

    def remember(self, scroll):
        # Replacing a view can select the row twice before Qt lays out the
        # first panel. It does not own an established scroll position yet.
        self._stop_restore()
        if self.scroll_restored:
            self.state["scroll"] = scroll
            self.state["expanded"] = not self.details.body.isHidden()
