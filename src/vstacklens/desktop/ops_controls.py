"""Shared controls for the two standalone and embedded VMware panels."""
from __future__ import annotations

from PySide6.QtCore import Qt, QSignalBlocker, Signal
from PySide6.QtWidgets import (
    QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, QLabel,
    QListWidget, QListWidgetItem, QPushButton, QVBoxLayout, QWidget,
)


def plain_label(value="", *, name=""):
    label = QLabel(value)
    label.setTextFormat(Qt.TextFormat.PlainText)
    label.setWordWrap(True)
    if name:
        label.setObjectName(name)
    return label


def set_appearance(widget, property_name, value):
    if widget.property(property_name) == value:
        return
    widget.setProperty(property_name, value)
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class EnvironmentPicker(QComboBox):
    """Look up the latest archive list when opened. Only public fields are copied."""

    def __init__(self, environments, fill, parent=None):
        super().__init__(parent)
        self._environments = environments
        self._fill = fill
        self.setAccessibleName("从环境档案选择 vCenter")
        self.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self._load_profiles()
        self.activated.connect(self._choose)

    def _load_profiles(self):
        previous = self.currentData()
        with QSignalBlocker(self):
            self.clear()
            self.addItem("手动填写", None)
            for env in self._environments():
                if env.enabled and env.address:
                    self.addItem(f"{env.name} · {env.address}", (env.address, env.username))
            self.setCurrentIndex(max(0, self.findData(previous)))

    def showPopup(self):
        self._load_profiles()
        super().showPopup()

    def _choose(self, index):
        profile = self.itemData(index)
        if profile:
            self._fill(*profile)


class ExecutionTargets(QWidget):
    """Enroll exactly the observed address and instance UUID via module storage."""

    changed = Signal()

    def __init__(self, read_entries, save_entries, normalize, can_edit, parent=None):
        super().__init__(parent)
        self._read_entries = read_entries
        self._save_entries = save_entries
        self._normalize = normalize
        self._can_edit = can_edit
        self.target = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        self.identity = plain_label("执行目标未读取")
        self.identity.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        row.addWidget(self.identity, 1)
        self.register_button = QPushButton("登记为允许执行的目标")
        self.register_button.setObjectName("outlineButton")
        self.register_button.clicked.connect(self.register_target)
        row.addWidget(self.register_button)
        self.manage_button = QPushButton("查看允许清单")
        self.manage_button.setObjectName("quietButton")
        self.manage_button.clicked.connect(self.manage_targets)
        row.addWidget(self.manage_button)
        layout.addLayout(row)
        self.error = plain_label()
        self.error.setProperty("opsTone", "danger")
        self.error.hide()
        layout.addWidget(self.error)
        self.refresh()

    def _entry(self, address, instance):
        return self._normalize(address), instance.strip().casefold()

    def set_target(self, address="", instance=""):
        self.target = None
        self.error.hide()
        if address and instance:
            try:
                self.target = self._entry(address, instance)
            except ValueError as exc:
                self._show_error(str(exc))
        self.refresh()

    def _entries(self):
        return list(dict.fromkeys(self._entry(*row) for row in self._read_entries()))

    def _show_error(self, message):
        self.error.setText(message)
        self.error.show()

    def refresh(self):
        self.register_button.hide()
        if self.target is None:
            self.identity.setText("执行目标未读取")
            return
        address, uuid = self.target
        try:
            registered = self.target in self._entries()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.identity.setText(f"{address}\ninstanceUuid  {uuid}")
            self._show_error(f"允许清单读取失败。{exc}")
            return
        self.identity.setText(f"{address}\ninstanceUuid  {uuid} · {'已登记' if registered else '未登记'}")
        self.register_button.setVisible(not registered)
        self.register_button.setEnabled(self._can_edit())

    def confirmation_dialog(self, target, *, remove=False):
        dialog = QDialog(self)
        dialog.setWindowTitle("删除允许执行的目标" if remove else "登记为允许执行的目标")
        dialog.setMinimumWidth(420)
        layout = QVBoxLayout(dialog)
        form = QFormLayout()
        form.addRow("vCenter 地址", plain_label(target[0]))
        form.addRow("instanceUuid", plain_label(target[1]))
        layout.addLayout(form)
        prompt = "删除后，该地址和实例不能执行真实操作。" if remove else "请核对地址和实例 UUID。登记后仍需完成原有执行确认。"
        layout.addWidget(plain_label(prompt))
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        confirm = buttons.button(QDialogButtonBox.StandardButton.Ok)
        confirm.setText("确认删除" if remove else "确认登记")
        if not remove:
            confirm.setObjectName("primaryButton")
        cancel = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        cancel.setText("取消")
        cancel.setDefault(True)
        cancel.setFocus()
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        return dialog

    def _update(self, target, *, remove=False):
        if not self._can_edit():
            self._show_error("请等待本模块当前操作结束后修改允许清单。")
            return False
        dialog = self.confirmation_dialog(target, remove=remove)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        dialog.deleteLater()
        if not accepted or not self._can_edit() or (not remove and self.target != target):
            return False
        self.error.hide()
        try:
            entries = self._entries()
            if remove:
                entries = [row for row in entries if row != target]
            elif target not in entries:
                entries.append(target)
            self._save_entries(entries)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self._show_error(f"允许清单保存失败。{exc}")
            return False
        self.refresh()
        self.changed.emit()
        return True

    def register_target(self):
        if self.target is not None:
            self._update(self.target)

    def manage_targets(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("允许执行的 vCenter")
        dialog.resize(560, 320)
        layout = QVBoxLayout(dialog)
        entries = QListWidget()
        entries.setAccessibleName("已登记的地址与实例 UUID")
        layout.addWidget(entries)
        status = plain_label()
        layout.addWidget(status)
        actions = QHBoxLayout()
        remove = QPushButton("删除所选登记")
        remove.setObjectName("outlineButton")
        close = QPushButton("关闭")
        close.setDefault(True)
        actions.addWidget(remove)
        actions.addStretch()
        actions.addWidget(close)
        layout.addLayout(actions)

        def selection_changed():
            remove.setEnabled(entries.currentItem() is not None and self._can_edit())

        def populate():
            entries.clear()
            try:
                for address, uuid in self._entries():
                    item = QListWidgetItem(f"{address}    {uuid}")
                    item.setData(Qt.ItemDataRole.UserRole, (address, uuid))
                    entries.addItem(item)
                status.setText("" if entries.count() else "尚无登记")
            except (OSError, ValueError, KeyError, TypeError) as exc:
                status.setText(f"允许清单读取失败。{exc}")
            selection_changed()

        def remove_current():
            item = entries.currentItem()
            if item and self._update(item.data(Qt.ItemDataRole.UserRole), remove=True):
                populate()
            elif self.error.isVisible():
                status.setText(self.error.text())

        entries.currentItemChanged.connect(selection_changed)
        remove.clicked.connect(remove_current)
        close.clicked.connect(dialog.accept)
        populate()
        dialog.exec()
        dialog.deleteLater()
