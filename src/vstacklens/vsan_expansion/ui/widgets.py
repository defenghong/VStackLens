"""Small native Qt building blocks, sharing VStackLens theme tokens."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import (QCheckBox, QFrame, QGridLayout, QHBoxLayout, QLabel,
                             QLineEdit, QPlainTextEdit, QPushButton, QTableWidget,
                             QTableWidgetItem, QVBoxLayout, QWidget, QHeaderView,
                             QAbstractItemView, QStyledItemDelegate)

from vstacklens.desktop import theme
from .presentation import readable


TONE_ROLE = Qt.ItemDataRole.UserRole + 1


class ToneDelegate(QStyledItemDelegate):
    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        tone = index.data(TONE_ROLE)
        if tone:
            option.palette.setColor(QPalette.ColorRole.Text, QColor(theme.COLORS[tone]))


def label(text, *, title=False, tone=None):
    widget = QLabel(readable(text))
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    widget.setTextInteractionFlags(Qt.TextSelectableByMouse)
    if title:
        widget.setObjectName("sectionTitle")
    if tone:
        widget.setProperty("opsTone", tone)
    return widget


def section(title, subtitle=""):
    widget = QWidget()
    layout = QVBoxLayout(widget)
    layout.setContentsMargins(0, 12, 0, 0)
    layout.setSpacing(6)
    layout.addWidget(label(title, title=True))
    if subtitle:
        layout.addWidget(label(subtitle))
    return widget


def text_box(value, height=160):
    widget = QPlainTextEdit()
    widget.setReadOnly(True)
    widget.setPlainText(readable(value))
    widget.setMinimumHeight(height)
    widget.setMaximumHeight(height + 40)
    return widget


def table(headers, rows, *, max_height=320):
    widget = QTableWidget(len(rows), len(headers))
    widget.setHorizontalHeaderLabels(headers)
    widget.setAlternatingRowColors(False)
    widget.setEditTriggers(QAbstractItemView.NoEditTriggers)
    widget.setSelectionBehavior(QAbstractItemView.SelectRows)
    widget.setItemDelegate(ToneDelegate(widget))
    widget.verticalHeader().setVisible(False)
    widget.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
    widget.horizontalHeader().setStretchLastSection(True)
    widget.setWordWrap(True)
    for row, values in enumerate(rows):
        for column, value in enumerate(values):
            item = QTableWidgetItem("未能读取" if value is None else readable(value))
            item.setToolTip(item.text())
            widget.setItem(row, column, item)
    widget.resizeRowsToContents()
    widget.setFixedHeight(min(max_height, max(100, 43 + sum(widget.rowHeight(r) for r in range(widget.rowCount())))))
    return widget


def pill(text, grade):
    return label(text, tone={"block": "danger", "confirm": "warning", "pass": "success"}.get(grade, "subtext"))


class CheckCard(QFrame):
    confirmation = Signal(str, bool, str)
    reread = Signal(str)

    def __init__(self, finding, confirmed=False, note="", *, can_confirm=True):
        super().__init__()
        self.finding = finding
        self.setObjectName("checkCard")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(8)
        row = QHBoxLayout()
        row.addWidget(pill(finding.label, finding.grade))
        row.addWidget(label(f"{finding.code}  {finding.title}", title=True), 1)
        if finding.object_name:
            row.addWidget(label(finding.object_name))
        layout.addLayout(row)
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(5)
        for index, (name, value) in enumerate((("现状", finding.current), ("要求", finding.requirement),
                                               ("为什么影响扩容", finding.impact), ("怎么处理", finding.remedy))):
            heading = label(name)
            heading.setMinimumWidth(112)
            heading.setAlignment(Qt.AlignTop)
            heading.setObjectName("sectionTitle")
            grid.addWidget(heading, index, 0)
            grid.addWidget(label(value), index, 1)
        grid.setColumnStretch(1, 1)
        layout.addLayout(grid)
        actions = QHBoxLayout()
        self.note = QLineEdit(note)
        self.note.setPlaceholderText("确认备注（可选）")
        self.check = QCheckBox("确认继续")
        self.check.setChecked(confirmed)
        if finding.grade == "confirm" and can_confirm:
            actions.addWidget(self.check)
            actions.addWidget(self.note, 1)
            self.check.toggled.connect(lambda state: self.confirmation.emit(finding.code, state, self.note.text()))
            self.note.editingFinished.connect(lambda: self.confirmation.emit(finding.code, self.check.isChecked(), self.note.text()))
        if finding.grade == "block":
            refresh = QPushButton("重新检查本项")
            refresh.clicked.connect(lambda: self.reread.emit(finding.code))
            actions.addWidget(refresh)
        actions.addStretch()
        details_button = QPushButton("展开数据来源")
        details_button.setObjectName("quietButton")
        details_button.setCheckable(True)
        actions.addWidget(details_button)
        layout.addLayout(actions)
        self.details = text_box(finding.evidence, 180)
        self.details.setVisible(False)
        details_button.toggled.connect(self.details.setVisible)
        details_button.toggled.connect(lambda expanded: details_button.setText("收起数据来源" if expanded else "展开数据来源"))
        layout.addWidget(self.details)
