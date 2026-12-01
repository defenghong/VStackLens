"""Lazy VMware operations page. Child panels remain owned while off-screen."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFrame, QHBoxLayout, QHeaderView, QLabel, QPushButton,
    QSizePolicy, QStackedWidget, QTableWidget, QVBoxLayout, QWidget,
)

from vstacklens.desktop.ops_controls import plain_label
from vstacklens.desktop.theme import SIZES


def _expansion_panel(**options):
    from vstacklens.vsan_expansion.ui import create_panel

    return create_panel(**options)


def _disk_panel(**options):
    from vstacklens.disk_maintenance.ui import create_panel

    return create_panel(**options)


@dataclass(frozen=True, slots=True)
class OperationFeature:
    id: str
    name: str
    description: str
    status: str
    factory: Callable[..., QWidget]


FEATURES = (
    OperationFeature("vsan_expansion", "vSAN 扩容", "预检、规划并新增 vSAN 主机节点。", "可用", _expansion_panel),
    OperationFeature("disk_maintenance", "磁盘维护", "预检、迁移并维护 vSAN 磁盘。", "可用", _disk_panel),
)


class VMwareOperationsPage(QWidget):
    activity_changed = Signal()

    def __init__(self, environments, *, features=FEATURES, current_address=None, read_async=None):
        super().__init__()
        self._environments = environments
        self._current_address = current_address or (lambda: "")
        self._read_async = read_async
        self._record_address = ""
        self._record_generation = 0
        self._features = {feature.id: feature for feature in features}
        self.panels = {}
        self._errors = {}
        self._closing = False
        self._recent_card = None
        self._status = {}
        self._tabs = {}
        layout = QVBoxLayout(self)
        margin = SIZES["page_margin"]
        layout.setContentsMargins(margin, SIZES["page_top"], margin, margin)
        layout.setSpacing(SIZES["section_gap"])
        header = QHBoxLayout()
        self.back = QPushButton("返回 VMware 运维")
        self.back.setObjectName("quietButton")
        self.back.clicked.connect(self.show_catalog)
        header.addWidget(self.back)
        self.title = plain_label("VMware 运维", name="pageTitle")
        header.addWidget(self.title, 1)
        for feature in self._features.values():
            tab = QPushButton(feature.name)
            tab.setObjectName("environmentTab")
            tab.setCheckable(True)
            tab.clicked.connect(lambda _checked, key=feature.id: self.open_feature(key))
            self._tabs[feature.id] = tab
            header.addWidget(tab)
        layout.addLayout(header)
        self.stack = QStackedWidget()
        self.stack.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Ignored)
        layout.addWidget(self.stack, 1)
        self.catalog = self._catalog()
        self.stack.addWidget(self.catalog)
        self.show_catalog()

    def _catalog(self):
        from vstacklens.desktop.inspection_v5 import pill
        from vstacklens.desktop.navigation_icons import navigation_icon
        from vstacklens.desktop.theme import COLORS
        from vstacklens.desktop.ui_components import Card, action, label
        from vstacklens.desktop.widgets import RowSeparatorDelegate

        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, SIZES["card_gap"], 0, 0)
        layout.setSpacing(SIZES["card_gap"])
        cards = QHBoxLayout()
        cards.setSpacing(14)
        descriptions = {
            "vsan_expansion": ("vSAN 主机扩容", "读取集群基线，核对新主机网络和存储，分步加入集群。", "vSphere 7.0 / 8.0 · OSA", "进入扩容"),
            "disk_maintenance": ("vSAN 磁盘维护", "进入维护模式、迁移数据、换盘纳管并核对重同步。", "换盘前先进入维护模式", "进入维护"),
        }
        for feature in self._features.values():
            name, description, scope, caption = descriptions.get(
                feature.id, (feature.name, feature.description, "", "进入"))
            card = Card()
            card.setMinimumWidth(0)
            card.setMaximumWidth(350)
            card.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
            header = QHBoxLayout()
            logo = QLabel()
            logo.setObjectName("typeIcon")
            logo.setFixedSize(40, 40)
            logo.setAlignment(Qt.AlignCenter)
            key = "vcenter_management" if feature.id == "vsan_expansion" else "asset_center"
            logo.setPixmap(navigation_icon(key, size=23, color=COLORS["primary"]).pixmap(23, 23))
            header.addWidget(logo)
            header.addStretch()
            status = pill(feature.status, "success")
            self._status[feature.id] = status
            header.addWidget(status)
            card.box.addLayout(header)
            card.box.addWidget(label(name, "detail"))
            introduction = label(description)
            introduction.setWordWrap(True)
            card.box.addWidget(introduction)
            card.box.addStretch()
            divider = QFrame()
            divider.setObjectName("rowDivider")
            divider.setFixedHeight(1)
            card.box.addWidget(divider)
            footer = QHBoxLayout()
            tag = label(scope, "muted")
            tag.setWordWrap(True)
            footer.addWidget(tag, 1)
            enter = action(caption, lambda _=False, key=feature.id: self.open_feature(key), primary=True)
            enter.setAccessibleName("进入" + feature.name)
            footer.addWidget(enter)
            card.box.addLayout(footer)
            cards.addWidget(card, 1)
        cards.addStretch(1)
        layout.addLayout(cards)
        self._recent_card = Card("最近运维记录")
        self._recent_table = QTableWidget(0, 5)
        self._recent_table.setHorizontalHeaderLabels(["操作", "目标", "进度", "状态", "操作"])
        self._recent_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self._recent_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._recent_table.setProperty("cardTable", True)
        self._recent_table.setProperty("measureCellWidgets", True)
        self._recent_table.setShowGrid(False)
        self._recent_table.setItemDelegate(RowSeparatorDelegate(self._recent_table))
        self._recent_table.verticalHeader().hide()
        header = self._recent_table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        self._recent_card.box.addWidget(self._recent_table)
        self._recent_card.hide()
        layout.addWidget(self._recent_card)
        layout.addStretch(1)
        return page

    def _set_header(self, feature_id=None):
        self.title.setText(self._features[feature_id].name if feature_id else "VMware 运维")
        self.back.setVisible(feature_id is not None)
        for key, tab in self._tabs.items():
            tab.setVisible(feature_id is not None)
            tab.setChecked(key == feature_id)

    def show_catalog(self):
        self._set_header()
        self.stack.setCurrentWidget(self.catalog)
        if self.isVisible():
            self._refresh_recent_catalog()

    def showEvent(self, event):
        super().showEvent(event)
        if self.stack.currentWidget() is self.catalog:
            self._refresh_recent_catalog()

    def sync_environment(self):
        if self._current_address() == self._record_address:
            return
        self._recent_card.hide()
        if self.isVisible() and self.stack.currentWidget() is self.catalog:
            self._refresh_recent_catalog()

    def _refresh_recent_catalog(self):
        address = self._current_address()
        self._record_address = address
        self._record_generation += 1
        token = self._record_generation
        self._recent_card.hide()
        self._recent_table.setRowCount(0)
        if not address or self._read_async is None or self._closing:
            return

        from vstacklens.application.ops_overview import recent_operations

        def ready(records):
            if (not self._closing and token == self._record_generation
                    and address == self._current_address()):
                self._render_recent_catalog(records)

        self._read_async(lambda: recent_operations(address), ready, lambda _message: None)

    def _render_recent_catalog(self, records):
        from vstacklens.desktop.home_page import row
        from vstacklens.desktop.inspection_v5 import inline_cell, pill
        from vstacklens.desktop.ui_components import action

        table = self._recent_table
        table.setRowCount(0)
        for record in records:
            index = row(table, [record.operation, record.target, record.progress, record.status, ""], record.id)
            table.setRowHeight(index, 48)
            table.setCellWidget(index, 3, inline_cell(pill(record.status, record.tone)))
            view = action("查看记录", lambda _=False, item=record: self._view_recent_record(item))
            table.setCellWidget(index, 4, inline_cell(view, align=Qt.AlignRight))
        size = table.horizontalHeader().height() + sum(table.rowHeight(i) for i in range(table.rowCount()))
        table.setFixedHeight(size + 5)
        self._recent_card.setVisible(bool(records))

    def _view_recent_record(self, record):
        if self._record_address != self._current_address() or self._closing:
            return
        self.open_feature(record.feature)
        panel = self.panels.get(record.feature)
        if panel is None:
            return
        if not panel.operation_active():
            if record.feature == "disk_maintenance":
                panel.pages.setCurrentIndex(1)
                panel.record_id.setText(record.id)
            else:
                try:
                    index = next(i for i in range(panel.navigation.count())
                                 if panel.navigation.item(i).text().endswith("扩容记录"))
                    panel.show_page(index)
                    for combo in panel.scroll.widget().findChildren(QComboBox):
                        for row_index in range(combo.count()):
                            data = combo.itemData(row_index)
                            if isinstance(data, dict) and data.get("id") == record.id:
                                combo.setCurrentIndex(row_index)
                                return
                except (OSError, ValueError, KeyError, StopIteration):
                    # The existing expansion picker loads all journals at once.
                    # A damaged peer must not prevent viewing this entry.
                    pass
        self._show_recent_record_details(record)

    def _show_recent_record_details(self, record):
        from vstacklens.desktop.presentation import local_time

        dialog = QDialog(self)
        dialog.setAttribute(Qt.WA_DeleteOnClose)
        dialog.setWindowTitle("运维记录")
        layout = QVBoxLayout(dialog)
        layout.addWidget(plain_label(record.operation, name="sectionTitle"))
        for text in (record.target, record.progress, record.status, local_time(record.timestamp.isoformat())):
            if text:
                layout.addWidget(plain_label(text))
        identifier = plain_label(record.id)
        identifier.setTextInteractionFlags(Qt.TextSelectableByMouse)
        layout.addWidget(identifier)
        close = QPushButton("关闭")
        close.setObjectName("outlineButton")
        close.clicked.connect(dialog.close)
        layout.addWidget(close, alignment=Qt.AlignRight)
        dialog.show()

    def open_feature(self, feature_id):
        if self._closing:
            return
        feature = self._features[feature_id]
        self._set_header(feature_id)
        previous_error = self._errors.pop(feature_id, None)
        if previous_error is not None:
            self.stack.removeWidget(previous_error)
            previous_error.deleteLater()
        panel = self.panels.get(feature_id)
        if panel is None:
            try:
                panel = feature.factory(
                    embedded=True, environments=self._environments,
                    operation_guard=lambda: self._operation_block_reason(feature_id),
                )
                panel.activity_changed.connect(self._show_activity)
            except Exception as exc:
                self._show_load_error(feature_id, exc)
                return
            self.panels[feature_id] = panel
            self.stack.addWidget(panel)
        self.stack.setCurrentWidget(panel)
        self._show_activity()

    def _show_load_error(self, feature_id, exc):
        page = QWidget()
        layout = QVBoxLayout(page)
        title = plain_label("面板未能加载", name="sectionTitle")
        title.setProperty("opsTone", "danger")
        layout.addWidget(title)
        layout.addWidget(plain_label(f"{type(exc).__name__} · {exc}"))
        retry = QPushButton("重新加载")
        retry.setObjectName("outlineButton")
        retry.clicked.connect(lambda: self.open_feature(feature_id))
        layout.addWidget(retry, alignment=Qt.AlignmentFlag.AlignLeft)
        layout.addStretch()
        self._errors[feature_id] = page
        self._status[feature_id].setText("加载失败")
        self.stack.addWidget(page)
        self.stack.setCurrentWidget(page)

    def _operation_block_reason(self, feature_id):
        if self._closing:
            return "软件正在退出。"
        for key, panel in self.panels.items():
            if key != feature_id and panel.operation_active():
                return f"{self._features[key].name}正在执行，请等该操作完成或暂停。"
        return ""

    def _show_activity(self):
        for key, panel in self.panels.items():
            self._status[key].setText("执行中" if panel.operation_active() else self._features[key].status)
            panel.refresh_operation_controls()
        self.activity_changed.emit()

    def running_titles(self):
        return [self._features[key].name for key, panel in self.panels.items() if panel.operation_active()]

    def active_workers(self):
        return [worker for panel in self.panels.values() for worker in panel.active_workers()]

    def begin_shutdown(self):
        self._closing = True
        self.setEnabled(False)
        for panel in self.panels.values():
            panel.begin_shutdown()

    def release_sessions(self):
        for panel in self.panels.values():
            panel.release_session()
