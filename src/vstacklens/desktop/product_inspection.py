"""Product selection and results inside the existing warm desktop workbench.

Operate: select explicit archived targets, enter one target's credentials at a
 time, and inspect saved evidence. Existing vCenter-only execution stays intact.
"""
from __future__ import annotations
from vstacklens.desktop.field_scope import database_view

from dataclasses import replace
from functools import wraps
from pathlib import Path
import json
import hashlib
import sqlite3
import os

from PySide6.QtCore import Qt, QThread, Signal, QObject, QEvent, QTimer
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QLineEdit, QLabel,
    QCheckBox, QTabWidget, QListWidget, QListWidgetItem, QTextEdit,
    QTableWidgetItem, QMessageBox, QSplitter,
)

from vstacklens.application.connection_probe import redact_sensitive
from vstacklens.desktop.layout3a import button, page_layout, table, fill_table
from vstacklens.desktop.presentation import local_time, ui_text
from vstacklens.desktop.product_presentation import SAVED_STATUS_LABELS, check_presentation
from vstacklens.desktop.widgets import NoWheelComboBox, muted_label
from vstacklens.desktop.inspection_progress_view import InspectionProgressViewMixin, progress_view
from vstacklens.products.model import SessionCredential
from vstacklens.products.customer_values import customer_product_values
from vstacklens.reports.customer_names import hide_rule_ids
from vstacklens.products.management_scope import scope_label, module_scope, scoped_checks, MANAGEMENT_SCOPE_ID, SCOPE_SCHEMA_VERSION

def _legacy_product_read(read):
    """Build the retired page only for an explicit compatibility reader."""
    @wraps(read)
    def with_controls(self, *args, **kwargs):
        slot = self.__dict__.get("_deferred_product_slot")
        if slot is not None and "product_result_table" not in self.__dict__:
            page = self._build_legacy_product_results()
            layout = QVBoxLayout(slot)
            layout.setContentsMargins(0, 0, 0, 0)
            layout.addWidget(page)
            if read.__name__ != "_populate_product_result_targets":
                self._populate_product_result_targets()
                return
        return read(self, *args, **kwargs)

    return with_controls


class _ProductResultRowSizer(QObject):
    """Coalesce row sizing until this result table has its visible column widths."""

    def __init__(self, table):
        super().__init__(table)
        self._table = table
        self._scroll_value = None
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._resize_visible_rows)
        table.installEventFilter(self)
        table.viewport().installEventFilter(self)
        table.horizontalHeader().sectionResized.connect(self.schedule)

    def schedule(self, *_args, scroll_value=None):
        if scroll_value is not None:
            self._scroll_value = scroll_value
        if self._table.isVisible():
            self._timer.start(0)

    def eventFilter(self, watched, event):
        if event.type() in (QEvent.Show, QEvent.Resize):
            self.schedule()
        return super().eventFilter(watched, event)

    def _resize_visible_rows(self):
        table = self._table
        if not table.isVisible():
            return
        bar = table.verticalScrollBar()
        position = bar.value() if self._scroll_value is None else self._scroll_value
        self._scroll_value = None
        table.resizeRowsToContents()
        bar.setValue(min(position, bar.maximum()))


PRODUCT_NAMES = {"vcenter": "vCenter / vSAN", "nsx": scope_label("nsx"), "avi": scope_label("avi")}
LEGACY_PRODUCT_NAMES = {"vcenter": "vCenter / vSAN", "nsx": "NSX", "avi": "AVI"}
STATUS_NAMES = {
    "normal": "正常", "abnormal": "异常", "attention": "需要关注",
    "not_deployed": "未部署", "not_applicable": "不适用",
    "permission_denied": "权限不足", "unsupported": "接口不支持",
    "collection_failed": "采集失败", "insufficient_data": "资料不足",
    "cancelled": "已取消",
}
VERIFICATION_NAMES = {
    "fixture": "离线样本", "simulated": "模拟样本", "offline_replay": "离线重放",
    "unverified": "未验证", "live_observed": "本次读取（未逐项对照）",
    "live_compared": "实验环境已对照", "lab_live": "实验环境实测",
    "pending_live_comparison": "待实验环境对照", "live_business_validated": "业务场景已验证",
}
COMPLETENESS_NAMES = {"complete": "完整", "partial": "部分数据", "incomplete": "不完整", "missing": "缺失"}


def product_result_name(module):
    """Marked results use the published scope; unmarked history keeps its name."""
    product = module.get("product", "")
    try:
        scope = module_scope(module) if product in {"nsx", "avi"} else None
    except ValueError:
        return LEGACY_PRODUCT_NAMES.get(product, product) + "（范围待确认）"
    return scope.label if scope else LEGACY_PRODUCT_NAMES.get(product, product)


def verification_label(value):
    return VERIFICATION_NAMES.get(value, "未确认验证层级")


def execution_label(value):
    return {"pending": "待处理", "not_started": "未开始", "not_run": "未执行", "completed": "完成",
            "partial": "部分完成", "failed": "失败", "cancelled": "已取消", "running": "进行中",
            "diagnostic_only": "仅失败诊断"}.get(value, ui_text(value))


def product_schema_ready(db_path):
    """Opening a page never creates or migrates a database."""
    from vstacklens.products.store import schema_ready
    try:
        return schema_ready(db_path)
    except (sqlite3.Error, OSError):
        return False


class IntegratedInspectionWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, service, request):
        super().__init__()
        self.service = service
        self.request = request

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        secrets = tuple(c.password for c in self.request.credentials.values() if c.password)
        try:
            result = self.service.run(self.request, progress_callback=self.progress.emit,
                                      cancel_requested=self.isInterruptionRequested)
            self.completed.emit(result)
        except Exception as exc:  # Keep errors local and credentials out of Qt signals.
            self.failed.emit(redact_sensitive(exc, *secrets))
        finally:
            for credential in self.request.credentials.values():
                credential.clear()
            self.request.credentials.clear()


class ProductConnectionTabs(QTabWidget):
    """Hidden product forms do not stretch the current vCenter editor."""
    def sizeHint(self):
        hint = super().sizeHint()
        current = self.currentWidget()
        if current is not None:
            hint.setHeight(current.sizeHint().height() + self.tabBar().sizeHint().height() + 4)
        return hint

    def minimumSizeHint(self):
        hint = super().minimumSizeHint()
        current = self.currentWidget()
        if current is not None:
            hint.setHeight(current.minimumSizeHint().height() + self.tabBar().minimumSizeHint().height() + 4)
        return hint


class ProductInspectionMixin(InspectionProgressViewMixin):
    def _cached_product_rows(self, target_id=None):
        data = getattr(self, '_product_data', {})
        rows = data.get('rows', [])
        if target_id:
            ids = data.get('target_runs', {}).get(target_id, set())
            return [row for row in rows if row['run_id'] in ids]
        return rows

    def _product_task_label(self, run_id):
        """Reuse the report center's stable display label, never allocate IDs."""
        if not run_id or not getattr(self, '_product_data', {}).get('ready'):
            return None
        if any(row["run_id"] == run_id for row in self._cached_product_rows()):
            return "任务 · " + hashlib.sha256(str(run_id).encode()).hexdigest()[:8]
        return None

    def _available_product_reports(self, run_id, run=None):
        """A delivery needs a successful registration for this task and an existing file."""
        if run is None:
            run = getattr(self, "_product_data", {}).get("runs", {}).get(run_id)
        if not run or run.get("run_id") != run_id:
            return {}
        formats = {}
        names = {"html": "HTML", "docx": "Word", "pdf": "PDF"}
        for report in run.get("reports", []):
            kind = names.get(str(report.get("format", "")).casefold())
            if not kind or report.get("status") != "success" or report.get("run_id", run_id) != run_id:
                continue
            try:
                path = Path(report["path"])
                if path.is_file():
                    formats[kind] = path
            except (OSError, TypeError, KeyError, ValueError):
                continue
        return formats

    def _sync_product_customer_context(self):
        # Display names belong to this inspection. Product selection only changes target IDs.
        if hasattr(self, "customer_input"):
            self.customer_input.setReadOnly(False)

    def _product_snapshot_name(self, run, target):
        product = target.get("product", "")
        module = next((m for m in run.get("modules", []) if m.get("target_id") == target.get("target_id") and m.get("product") == product), {"product": product})
        return product_result_name(module)

    def _product_run_kind(self, run):
        modules = run.get("modules", [])
        scopes = []
        for module in modules:
            if module.get("product") not in {"nsx", "avi"}:
                return "综合巡检"
            try:
                scope = module_scope(module)
                scoped_checks(module)
            except ValueError:
                return "范围待核对"
            if scope is None:
                return "综合巡检"
            scopes.append(scope)
        if len(scopes) == 1:
            return scopes[0].label
        return "管理端综合巡检" if scopes else "综合巡检"

    def _product_context_text(self):
        """Read current or frozen product identities for the common context bar."""
        active = getattr(self, "_active_module", "")
        if active not in {"dashboard", "report_center", "inspection_center"}:
            return None
        if active == "inspection_center" and (self.inspection_pages.currentIndex() not in {1, 4}
                or self.inspection_pages.currentIndex() == 1 and not self._has_product_scope()):
            return None
        if active == "inspection_center" and self.inspection_pages.currentIndex() == 1 and self._has_product_scope():
            product=self._current_connection_product()
            targets = [t for t in self._selected_product_targets() if t.product==product]
            parts = [f"{PRODUCT_NAMES[t.product]} · {t.customer_name} / {t.site_name} · {t.name} · {t.host}" for t in targets]
            if product=='vcenter':
                parts.insert(0, f"vCenter · {self.customer_input.text()} / {self.site_input.text()} · {self.vcenter_input.text() or '待填写目标'}")
            return "本次巡检目标：" + ("；".join(parts) or f"{PRODUCT_NAMES[product]} · 待选择目标")
        if not getattr(self, '_product_data', {}).get('ready'):
            return None
        run = None
        target_id = getattr(self, "_product_scope_target_id", None)
        if active == "inspection_center" and self.inspection_pages.currentIndex() == 4:
            run_id = self.product_result_run.currentData()
            run = self._product_data['runs'].get(run_id) if run_id else None
            if not run:
                return "产品结果 · 当前范围尚无巡检记录"
        elif active == "report_center":
            item = self._selected_report_item()
            if self._is_product_report_item(item):
                run = self._integrated_report_runs.get(item.run_id)
            elif item is not None:
                return None
        if run:
            targets = [t for t in run.get("targets", []) if not target_id or t.get("target_id") == target_id]
            parts = [f"{self._product_snapshot_name(run, t)} · {t.get('customer_name', '—')} / {t.get('site_name', '—')} · {t.get('name', '—')} · {t.get('host', '—')}" for t in targets]
            return f"{self._short_task(run.get('run_id'))} · " + ("；".join(parts) or "目标记录不足")
        if target_id:
            target = next((t for t in self._product_data['targets'] if t.target_id == target_id), None)
            if target:
                return f"产品档案：{PRODUCT_NAMES.get(target.product, target.product)} · {target.customer_name} / {target.site_name} · {target.name} · {target.host}"
        if not getattr(getattr(self, "_overview", None), "has_data", False):
            runs = self._cached_product_rows()
            if runs:
                latest = self._product_data['runs'].get(runs[0]["run_id"])
                targets = (latest or {}).get("targets", [])
                parts = [f"{self._product_snapshot_name(latest, t)} · {t.get('customer_name', '—')} / {t.get('name', '—')}" for t in targets]
                return f"最近产品巡检：{self._short_task(runs[0]['run_id'])} · " + ("；".join(parts) or "目标记录不足")
        return None

    def _build_product_scope(self, card, vcenter_form):
        self._product_credentials = {}
        self._product_targets = []
        self._product_forms = {}
        self._product_loaded_ids = {"nsx": None, "avi": None}
        self._product_form_loading = False
        self._product_result_run_id = None
        self._product_scope_target_id = None
        self._integrated_report_runs = {}
        self._integrated_report_formats = {}
        scope = QHBoxLayout()
        scope.addWidget(QLabel("巡检范围"))
        self.product_scope_checks = {}
        for product, title in PRODUCT_NAMES.items():
            control = QCheckBox(title)
            control.setChecked(product == "vcenter")
            control.toggled.connect(self._product_scope_changed)
            self.product_scope_checks[product] = control
            scope.addWidget(control)
        scope.addStretch(1)
        card.layout.addLayout(scope)
        # The workbench moves the editable controls into its visible cards.
        # Keep their legacy tab container out of the initial layout measurement.
        self.product_connection_tabs = ProductConnectionTabs(card)
        self.product_connection_tabs.hide()
        self.product_connection_tabs.currentChanged.connect(self._product_connection_tab_changed)
        self.product_connection_tabs.setDocumentMode(True)
        legacy = QWidget(); legacy.setLayout(vcenter_form)
        self.product_connection_tabs.addTab(legacy, "vCenter / vSAN")
        for product in ("nsx", "avi"):
            panel = QWidget(); layout = QVBoxLayout(panel)
            layout.setContentsMargins(0, 8, 0, 0)
            targets = QListWidget(); targets.setMinimumHeight(64); targets.setMaximumHeight(104)
            targets.setSelectionMode(QListWidget.SingleSelection)
            targets.itemChanged.connect(lambda item, p=product: self._product_target_checked(p, item))
            targets.currentItemChanged.connect(lambda current, previous, p=product: self._product_target_changed(p, current, previous))
            layout.addWidget(muted_label("勾选本次目标，点选一行填写该目标的连接凭据。"))
            layout.addWidget(targets)
            fields = QFormLayout()
            address = QLineEdit(); address.setReadOnly(True); address.setPlaceholderText("先在环境档案登记目标")
            username = QLineEdit(); password = QLineEdit(); password.setEchoMode(QLineEdit.Password)
            password.setPlaceholderText("仅本次运行，按目标独立保存于内存")
            tenant = QLineEdit("admin")
            for title, field in (("地址", address), ("用户名", username), ("密码", password)):
                fields.addRow(title, field)
            if product == "avi":
                fields.addRow("租户", tenant)
            else:
                tenant.hide()
            layout.addLayout(fields)
            layout.addWidget(button("登记产品目标", lambda checked=False, p=product: self._open_product_registration(p)))
            self._product_forms[product] = dict(targets=targets, address=address, username=username,
                                                 password=password, tenant=tenant)
            for field in (username, password, tenant):
                field.textChanged.connect(lambda _text, p=product: self._remember_product_credential(p))
            self.product_connection_tabs.addTab(panel, PRODUCT_NAMES[product])
            self.product_connection_tabs.setTabVisible(self.product_connection_tabs.count() - 1, False)
        card.layout.addWidget(self.product_connection_tabs)
        self.product_experimental_hint = muted_label("NSX / AVI 为实验能力；本次运行不会进入批量或计划巡检。")
        self.product_experimental_hint.hide(); card.layout.addWidget(self.product_experimental_hint)

    def _product_scope_changed(self, *_args):
        self._reset_product_current_result()
        if not hasattr(self, "product_connection_tabs"):
            return
        products = list(PRODUCT_NAMES)
        for index, product in enumerate(products):
            self.product_connection_tabs.setTabVisible(index, self.product_scope_checks[product].isChecked())
        selected = [i for i, p in enumerate(products) if self.product_scope_checks[p].isChecked()]
        if selected and not self.product_connection_tabs.isTabVisible(self.product_connection_tabs.currentIndex()):
            self.product_connection_tabs.setCurrentIndex(selected[0])
        self.product_experimental_hint.setVisible(any(self.product_scope_checks[p].isChecked() for p in ("nsx", "avi")))
        self._sync_product_customer_context()
        if hasattr(self, "scope_label"):
            self._update_task_summary()
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()

    def _reset_product_current_result(self):
        if self._running or not hasattr(getattr(self, "current_result", None), "modules"):
            return
        self.current_result = None
        self._standard_presentation()
        for control in (self.open_report_button, self.open_word_button, self.open_pdf_button, self.open_dir_button):
            control.setEnabled(False)

    def _has_product_scope(self):
        return any(control.isChecked() for key, control in getattr(self, "product_scope_checks", {}).items() if key != "vcenter")

    def _open_product_registration(self, product):
        owner = self.inspection_environment_combo.currentData()
        self.go_to_module("vcenter_management")
        self._edit_environment(None, owner_id=owner)
        self.environment_product_input.setCurrentIndex(self.environment_product_input.findData(product))

    def _remember_product_credential(self, product):
        if self._product_form_loading:
            return
        target_id = self._product_loaded_ids.get(product)
        if not target_id:
            return
        fields = self._product_forms[product]
        old = self._product_credentials.pop(target_id, None)
        if old:
            old.clear()
        self._product_credentials[target_id] = SessionCredential(
            username=fields["username"].text(), password=fields["password"].text(),
            tenant=fields["tenant"].text() or "admin",
        )

    def _product_target_changed(self, product, current, previous):
        self._remember_product_credential(product)
        target_id = current.data(Qt.UserRole) if current else None
        self._product_loaded_ids[product] = target_id
        target = next((t for t in self._product_targets if t.target_id == target_id), None)
        fields = self._product_forms[product]
        saved = self._product_credentials.get(target_id)
        self._product_form_loading = True
        try:
            fields["address"].setText((f"{target.host}:{target.port}" if target.port != 443 else target.host) if target else "")
            fields["username"].setText(saved.username if saved else target.username if target else "")
            fields["password"].setText(saved.password if saved else "")
            fields["tenant"].setText(saved.tenant if saved else "admin")
        finally:
            self._product_form_loading = False
        self._sync_product_customer_context()
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()

    def _product_target_checked(self, product, item):
        if self._product_form_loading:
            return
        self._reset_product_current_result()
        if item.checkState() != Qt.Checked:
            target_id = item.data(Qt.UserRole)
            credential = self._product_credentials.pop(target_id, None)
            if credential:
                credential.clear()
            if self._product_loaded_ids.get(product) == target_id:
                self._product_forms[product]["password"].clear()
        self._sync_product_customer_context()
        if hasattr(self, "scope_label"):
            self._update_task_summary()
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()

    def _clear_product_credentials(self):
        self._product_form_loading = True
        try:
            for credential in getattr(self, "_product_credentials", {}).values():
                credential.clear()
            self._product_credentials = {}
            for fields in getattr(self, "_product_forms", {}).values():
                fields["password"].clear()
                fields["username"].clear()
                fields["tenant"].setText("admin")
        finally:
            self._product_form_loading = False

    def _set_product_controls_running(self, running):
        for control in self.product_scope_checks.values():
            control.setEnabled(not running)
        self.product_connection_tabs.setEnabled(not running)

    def _populate_product_targets(self):
        if not hasattr(self, "_product_forms"):
            return
        def signature(target):
            return target.customer_id, target.site_id, target.host, target.port, target.username

        old_targets = {target.target_id: signature(target) for target in self._product_targets}
        targets = getattr(self, "_product_data", {}).get("targets", [])
        targets = [target for target in targets if target.enabled and target.product in {"nsx", "avi"}]
        current_targets = {target.target_id: target for target in targets}
        for target_id, credential in list(self._product_credentials.items()):
            target = current_targets.get(target_id)
            if not target or old_targets.get(target_id) != signature(target):
                credential.clear()
                self._product_credentials.pop(target_id, None)
                if target_id in self._product_loaded_ids.values():
                    self._product_form_loading = True
                    try:
                        for product, loaded in self._product_loaded_ids.items():
                            if loaded == target_id:
                                self._product_forms[product]["password"].clear()
                    finally:
                        self._product_form_loading = False
        self._product_targets = targets
        for product, fields in self._product_forms.items():
            widget = fields["targets"]
            checked = {
                widget.item(index).data(Qt.UserRole) for index in range(widget.count())
                if widget.item(index).checkState() == Qt.Checked
            }
            current = self._product_loaded_ids.get(product)
            blocked = widget.blockSignals(True)
            try:
                widget.clear()
                for target in targets:
                    if target.product != product:
                        continue
                    item = QListWidgetItem(f"{target.customer_name} / {target.name} · {target.host}")
                    item.setData(Qt.UserRole, target.target_id)
                    item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                    item.setCheckState(Qt.Checked if target.target_id in checked else Qt.Unchecked)
                    item.setToolTip(
                        f"{target.name} · {target.host}\n"
                        f"{target.customer_name} / {target.site_name}\n{target.target_id}"
                    )
                    widget.addItem(item)
                    if target.target_id == current:
                        widget.setCurrentItem(item)
                if widget.currentRow() < 0 and widget.count():
                    widget.setCurrentRow(0)
            finally:
                widget.blockSignals(blocked)
            self._product_target_changed(product, widget.currentItem(), None)
        if self._legacy_product_updates_needed():
            self._populate_product_result_targets()

    def _selected_product_targets(self):
        selected = set()
        for product, fields in self._product_forms.items():
            if not self.product_scope_checks[product].isChecked():
                continue
            widget = fields["targets"]
            selected.update(widget.item(i).data(Qt.UserRole) for i in range(widget.count()) if widget.item(i).checkState() == Qt.Checked)
        return [t for t in self._product_targets if t.target_id in selected]

    def _start_product_inspection(self):
        if self.worker is not None or self._running or self._batch_closing:
            return
        from vstacklens.application.integrated_inspection import (
            IntegratedInspectionRequest,
            IntegratedInspectionService,
        )
        if not getattr(self, "_product_data", {}).get("ready"):
            QMessageBox.warning(self, "产品档案尚未启用", "请先在环境档案中启用产品档案。")
            return
        for product in self._product_forms:
            self._remember_product_credential(product)
        targets = self._selected_product_targets()
        errors = []
        for product in ("nsx", "avi"):
            if self.product_scope_checks[product].isChecked() and not any(t.product == product for t in targets):
                errors.append(f"请勾选至少一个 {PRODUCT_NAMES[product]} 目标。")
        if len({t.customer_id for t in targets}) > 1:
            errors.append("一份综合巡检报告只能选择同一客户的目标；请调整勾选范围。")
        cfg = self._current_config()
        if self.product_scope_checks["vcenter"].isChecked():
            errors.extend(self.service.validate_config(cfg))
            if not errors:
                try:
                    targets.insert(0, self._integrated_vcenter_target(cfg, targets))
                except (ValueError, OSError, sqlite3.Error) as exc:
                    errors.append(str(exc))
        if not errors and len({t.customer_id for t in targets}) > 1:
            errors.append("一份综合巡检报告只能选择同一客户的目标；请调整勾选范围。")
        centers = {t.target_id for t in targets if t.product == "vcenter"}
        if centers and any(t.owner_vcenter_id and t.owner_vcenter_id not in centers for t in targets):
            errors.append("附加产品不属于所选 vCenter 环境。")
        credentials = {}
        for target in targets:
            if target.product == "vcenter":
                credential = SessionCredential(cfg.username, cfg.password)
            else:
                credential = self._product_credentials.get(target.target_id)
            if not credential or not credential.username.strip() or not credential.password:
                errors.append(f"请填写 {PRODUCT_NAMES[target.product]} · {target.name} 的用户名和密码。")
            else:
                credentials[target.target_id] = replace(credential)
        if errors:
            for credential in credentials.values():
                credential.clear()
            QMessageBox.warning(self, "巡检资料未完成", hide_rule_ids("\n".join(errors)))
            return
        request = IntegratedInspectionRequest(
            db_path=self._db_path(),
            report_output_dir=cfg.report_output_dir,
            targets=targets,
            credentials=credentials,
            customer_name=self.customer_input.text().strip(),
            report_title=self.report_title_input.text().strip() or "综合巡检报告",
            rulepack_path=cfg.rulepack_path,
            experimental=True,
        )
        self.current_result = None
        self._standard_presentation()
        self._running = True
        self._inspection_progress_product = self._current_connection_product()
        self.start_button.setEnabled(False)
        self.cancel_inspection_button.setEnabled(True)
        self.cancel_inspection_button.show()
        for control in (self.open_report_button, self.open_word_button, self.open_pdf_button, self.open_dir_button):
            control.setEnabled(False)
        self.inspection_environment_combo.setEnabled(False)
        self._set_product_controls_running(True)
        self.progress_bar.setValue(0)
        self.stage_label.setText("准备综合巡检")
        self.status_label.setText("正在准备所选目标")
        self.result_summary.clear()
        self.worker = IntegratedInspectionWorker(IntegratedInspectionService(legacy_service=self.service), request)
        self.worker.progress.connect(self._inspection_progress)
        self.worker.completed.connect(self._product_inspection_completed)
        self.worker.failed.connect(self._inspection_failed)
        self.worker.finished.connect(self._worker_finished)
        self._clear_product_credentials()
        self.password_input.clear()
        self.worker.start()

    def _integrated_vcenter_target(self, cfg, products):
        from vstacklens.application.connection_probe import normalize_vcenter_address
        from vstacklens.products.model import TargetRef

        env_id = self._inspection_environment_id
        archives = self._environment_archives
        if not env_id:
            endpoint = normalize_vcenter_address(cfg.vcenter, cfg.port)
            customers = {target.customer_id for target in products}
            matches = [
                env for env in archives
                if env.host.casefold() == endpoint.host.casefold() and env.port == endpoint.port
            ]
            if matches:
                eligible = [env for env in matches if not customers or env.customer_id in customers]
                if len(eligible) != 1:
                    raise ValueError("请选择具体的 vCenter 环境。")
                env_id = eligible[0].environment_id
            else:
                if not products or any(target.owner_vcenter_id for target in products):
                    raise ValueError("请选择附加产品所属的 vCenter 环境。")
                owner = products[0]
                env_id = self.service.save_environment_archive(
                    self._db_path(), name=cfg.vcenter, customer_id=owner.customer_id,
                    customer_name=owner.customer_name, site_name=owner.site_name,
                    address=cfg.vcenter, username="",
                )
                return TargetRef(
                    env_id, "vcenter", owner.customer_id, owner.site_id, cfg.vcenter, endpoint.host,
                    port=endpoint.port, username="", customer_name=owner.customer_name, site_name=owner.site_name,
                )
        env = next((e for e in archives if e.environment_id == env_id), None)
        if env is None or not env.enabled:
            raise ValueError("当前 vCenter 档案不可用，请重新选择。")
        return TargetRef(
            env.environment_id, "vcenter", env.customer_id, env.site_id, env.name, env.host,
            port=env.port, username=env.username, customer_name=env.customer_name, site_name=env.site_name,
        )

    def _product_inspection_completed(self, result):
        from vstacklens.desktop.field_scope import worker_matches_database
        if not worker_matches_database(self):
            return
        self.current_result = result
        self._product_result_run_id = result.run_id
        self.progress_bar.setValue(100)
        self.stage_label.setText("巡检已取消" if result.state == "cancelled" else "综合巡检已结束")
        stages = []
        for module in result.modules:
            collected = execution_label(module["collection_state"])
            analyzed = execution_label(module["analysis_state"])
            delivered = execution_label(module["delivery_state"])
            stages.append((product_result_name(module), collected, analyzed, delivered))
        self.status_label.setText("；".join(
            f"{name}：采集 {collected}，分析 {analyzed}，报告 {delivered}"
            for name, collected, analyzed, delivered in stages
        ))
        self._sync_current_product_delivery_buttons()
        self.open_dir_button.setEnabled(result.report_dir.is_dir())
        self.cancel_inspection_button.setEnabled(False)
        self.cancel_inspection_button.hide()
        lines = [f"任务：{result.run_id}"]
        for module, (name, collected, analyzed, delivered) in zip(result.modules, stages):
            lines.append(f"{name} · {module['target_name']}：采集 {collected} / 分析 {analyzed} / 交付 {delivered}")
        for name in ("html_error", "docx_error", "pdf_error"):
            if getattr(result, name, ""):
                lines.append(getattr(result, name))
        lines.extend(getattr(result, 'report_warnings', []) or [])
        if getattr(result, 'report_warnings', []):
            self.status_label.setText(self.status_label.text() + '；' + '；'.join(result.report_warnings))
        self.result_summary.append("\n".join(lines))
        for product in {module["product"] for module in result.modules}:
            with self._inspection_progress_view_for(product):
                self.progress_bar.setRange(0, 100)
                self.progress_bar.setValue(100)
                self.stage_label.setText("巡检已取消" if result.state == "cancelled" else "巡检已结束")
                own = [line for module, line in zip(result.modules, lines[1:]) if module["product"] == product]
                self.status_label.setText("\n".join(own))
                self.result_summary.setPlainText("\n".join([lines[0], *own]))
                self._last_connection_diagnostic = ""
                self.copy_diagnostic_button.setEnabled(False)
        self.scope_label.setText("\n".join(lines[:len(result.modules) + 1]))
        self.scope_hint.setText("不计算跨产品总分；请核对每项来源、时间与覆盖限制。")
        self.standard_summary.layout.itemAt(0).widget().setText("结果摘要")
        self._refresh_all_data()
        if self._legacy_product_updates_needed():
            self._populate_product_results()
        self._nov_standard_completed(result, self.stage_label.text(), self.status_label.text())

    def _sync_current_product_delivery_buttons(self):
        result = getattr(self, 'current_result', None)
        if result is None or not hasattr(result, 'modules'):
            return
        formats = self._available_product_reports(result.run_id)
        self.open_report_button.setEnabled("HTML" in formats)
        self.open_word_button.setEnabled("Word" in formats)
        self.open_pdf_button.setEnabled("PDF" in formats)
        self.view_standard_report_button.setEnabled(any(c.isEnabled() for c in (self.open_report_button, self.open_word_button, self.open_pdf_button)))

    def _product_results_page(self):
        if self.__dict__.get("_building_initial_pages") and hasattr(self, "_new_asset_page"):
            self._deferred_product_slot = QWidget()
            return self._deferred_product_slot
        return self._build_legacy_product_results()

    def _legacy_product_updates_needed(self):
        slot = self.__dict__.get("_deferred_product_slot")
        return slot is None or slot.isVisible()

    def _build_legacy_product_results(self):
        page, layout = page_layout("产品结果")
        layout.addWidget(muted_label("NSX / AVI 与综合任务的已保存证据；历史记录不代表实时状态。"))
        filters = QHBoxLayout()
        self.product_result_target = NoWheelComboBox()
        self.product_result_target.addItem("全部产品目标", None)
        self.product_result_target.currentIndexChanged.connect(self._populate_product_result_runs)
        self.product_result_run = NoWheelComboBox()
        self.product_result_run.currentIndexChanged.connect(self._populate_product_results)
        self.product_result_status = NoWheelComboBox()
        self.product_result_status.addItem("全部结论", None)
        for value, title in {**SAVED_STATUS_LABELS, **STATUS_NAMES}.items():
            self.product_result_status.addItem(title, value)
        self.product_result_status.currentIndexChanged.connect(self._populate_product_results)
        filters.addWidget(self.product_result_target, 2)
        filters.addWidget(self.product_result_run, 2)
        filters.addWidget(self.product_result_status)
        filters.addWidget(button("刷新结果", self._populate_product_result_runs))
        layout.addLayout(filters)
        self.product_result_summary = muted_label("尚无产品巡检记录。选择范围和产品目标，完成单次巡检后在此回查。")
        layout.addWidget(self.product_result_summary)
        self.product_result_table = table(self, ["产品 / 目标", "检查项", "结论", "采集时间", "验证层级"])
        self._product_result_row_sizer = _ProductResultRowSizer(self.product_result_table)
        self.product_result_table.currentCellChanged.connect(self._product_check_selected)
        self.product_result_detail = QTextEdit()
        self.product_result_detail.setReadOnly(True)
        splitter = QSplitter(Qt.Vertical)
        splitter.addWidget(self.product_result_table)
        splitter.addWidget(self.product_result_detail)
        splitter.setSizes([360, 180])
        layout.addWidget(splitter, 1)
        return page

    @_legacy_product_read
    def _populate_product_result_targets(self):
        if not hasattr(self, "product_result_target"):
            return
        if getattr(self, '_product_data', {}).get('loading'):
            return  # Keep the requested target until the matching worker result arrives.
        control = self.product_result_target
        old = self._product_scope_target_id or control.currentData()
        control.blockSignals(True)
        control.clear()
        control.addItem("全部产品目标", None)
        targets = getattr(self, '_product_data', {}).get('targets', [])
        for target in targets:
            control.addItem(
                f"{PRODUCT_NAMES.get(target.product, target.product)} · {target.customer_name} / {target.name}",
                target.target_id,
            )
        control.setCurrentIndex(max(0, control.findData(old)))
        control.blockSignals(False)
        self._populate_product_result_runs()

    @_legacy_product_read
    def _populate_product_result_runs(self, *_args):
        if not hasattr(self, "product_result_run"):
            return
        target_id = self.product_result_target.currentData()
        if not hasattr(self, "_nov_asset_page"):
            self._product_scope_target_id = target_id
        rows = self._cached_product_rows(target_id)
        control = self.product_result_run
        old = self._product_result_run_id or control.currentData()
        blocked = control.blockSignals(True)
        control.clear()
        for row in rows:
            run_id = row["run_id"]
            control.addItem(f"{local_time(row.get('started_at', ''))} · {self._short_task(run_id)}", run_id)
            control.setItemData(control.count() - 1, run_id, Qt.ToolTipRole)
        control.setCurrentIndex(max(0, control.findData(old)) if rows else -1)
        control.blockSignals(blocked)
        self._populate_product_results()

    @_legacy_product_read
    def _populate_product_results(self, *_args):
        if not hasattr(self, "product_result_table"):
            return
        run_id = self.product_result_run.currentData()
        table = self.product_result_table
        old_checks = getattr(self, "_product_result_checks", [])
        old_row = table.currentRow()
        same_run = getattr(self, "_product_result_displayed_run_id", None) == run_id
        old_key = (
            (old_checks[old_row][0]["target_id"], old_checks[old_row][1]["check_id"])
            if same_run and 0 <= old_row < len(old_checks) else None
        )
        old_scroll = table.verticalScrollBar().value()
        self._product_result_run_id = run_id
        self._product_result_displayed_run_id = run_id
        run = getattr(self, '_product_data', {}).get('runs', {}).get(run_id)
        selected = self.product_result_target.currentData()
        status = self.product_result_status.currentData()
        checks = []
        modules = []
        scope_errors = []
        if run:
            modules = [m for m in run.get("modules", []) if not selected or m["target_id"] == selected]
            for module in modules:
                try:
                    module_checks = scoped_checks(module)
                except ValueError as exc:
                    scope_errors.append((module, str(exc)))
                    continue
                for check in module_checks:
                    if not status or check_presentation(check)["key"] == status:
                        checks.append((module, check))
        self._product_result_scope_errors = scope_errors
        self._product_result_checks = checks
        self.product_result_table.blockSignals(True)
        fill_table(self.product_result_table, [[f"{product_result_name(m)} · {m['target_name']}", check_presentation(c)["title"],
                    check_presentation(c)["label"],
                    local_time(c.get("collected_at", m.get("completed_at", ""))),
                    verification_label(c.get("verification", "unverified"))] for m, c in checks])
        self.product_result_table.setMinimumHeight(120)
        self.product_result_table.setMaximumHeight(16777215)
        self.product_result_table.blockSignals(False)
        self.product_result_summary.setText(
            "\n".join(self._product_target_summary_lines(run, modules)) or "尚无该范围的产品结果；未取得数据不能视为正常。"
        )
        selected_row = next((row for row, (module, check) in enumerate(checks)
                             if (module["target_id"], check["check_id"]) == old_key), None)
        if checks:
            self.product_result_table.setCurrentCell(selected_row if selected_row is not None else 0, 0)
        self._product_result_row_sizer.schedule(scroll_value=old_scroll if selected_row is not None else 0)
        self._product_check_selected()
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()

    @_legacy_product_read
    def _product_check_selected(self, *_args):
        row = self.product_result_table.currentRow()
        checks = getattr(self, "_product_result_checks", [])
        if not 0 <= row < len(checks):
            scope_errors = getattr(self, "_product_result_scope_errors", [])
            if scope_errors:
                self.product_result_detail.setPlainText(hide_rule_ids("\n\n".join(
                    f"范围校验失败：{message}\n目标：{module.get('target_name', '—')}\n检查记录：\n"
                    + json.dumps(customer_product_values(module.get("checks", [])), ensure_ascii=False, indent=2)
                    for module, message in scope_errors)))
            else:
                self.product_result_detail.clear()
            return
        module, check = checks[row]
        sources = check.get("sources", [])
        scope = module_scope(module) if module.get("product") in {"nsx", "avi"} else None
        scope_text = scope.label if scope else "历史保存范围"
        self.product_result_detail.setPlainText(hide_rule_ids("\n".join([
            f"巡检范围：{scope_text}",
            f"对象：{check.get('object_name') or module['target_name']}",
            f"结论：{check_presentation(check)['label']} · {check_presentation(check)['fact']}",
            f"来源类别：{'NSX / AVI 原生告警' if check.get('judgement') == 'NATIVE' else '程序判断 / 读取值'}",
            f"判断依据：{check.get('basis', '') or '仅展示读取值'}",
            f"采集数据：{json.dumps(customer_product_values(check.get('values', {})), ensure_ascii=False, indent=2)}",
            f"采集来源：{json.dumps(sources, ensure_ascii=False, indent=2)}",
            f"完整性：{COMPLETENESS_NAMES.get(check.get('completeness'), '未记录')}；"
            f"验证层级：{verification_label(check.get('verification', 'unverified'))}"
            f"（{check.get('verification', 'unverified')}）",
            f"限制：{'；'.join(check.get('limitations', [])) or '未记录'}",
            f"模块采集错误：{json.dumps(module.get('errors', []), ensure_ascii=False)}",
            f"原生告警（独立记录原级别）：{json.dumps(module.get('native_alerts', []), ensure_ascii=False, indent=2)}",
            f"建议：{check.get('recommendation', '')}",
        ])))

    def _show_product_results(self, target_id=None, run_id=None):
        self._product_scope_target_id = target_id
        self._product_result_run_id = run_id
        self.go_to_module("inspection_center")
        self.inspection_pages.setCurrentIndex(4)
        self._environment_id = None
        self._refresh_all_data()
        self._populate_product_result_targets()
        self._update_current_object_bar()

    def _group_product_data(self):
        """Project the worker's product records onto the current browse scope."""
        data = getattr(self, "_product_data", {})
        if not data.get("ready"):
            return {"targets": [], "runs": {}, "rows": []}
        group = self.__dict__.get("_active_environment_group")
        groups = self.__dict__.get("_environment_groups", ())
        selected = getattr(self, "_product_scope_target_id", None)
        scope = (id(data), id(groups), group.key if group else None, self._environment_id, selected)
        old = self.__dict__.get("_group_product_cache")
        if old and old[0] == scope and old[1] is data:
            return old[2]
        archives = self.__dict__.get("_workbench_archives", self.__dict__.get("_environment_archives", ()))
        targets = data.get("targets", [])
        target_map = {target.target_id: target for target in targets}
        owner_groups = {}
        for item in groups:
            for owner in item.member_ids:
                owner_groups.setdefault(owner, set()).add(item.key)
        run_ids = set(group.run_ids) if group else set()
        members = set(group.member_ids) if group else set()

        def uniquely_bound(record):
            owner = record.get("owner_vcenter_id")
            owners = {owner} if owner else {
                env.environment_id for env in archives
                if env.customer_id == record.get("customer_id") and env.site_id == record.get("site_id")
            }
            possible = {key for owner in owners for key in owner_groups.get(owner, ())}
            return possible == {group.key}

        def belongs(run):
            frozen = run.get("targets") or []
            if selected:
                current = target_map.get(selected)
                return any(
                    entry.get("target_id") == selected and (
                        current is None or (
                            entry.get("customer_id") == current.customer_id and entry.get("product") == current.product
                        )
                    )
                    for entry in frozen
                )
            centers = [entry for entry in frozen if entry.get("product") == "vcenter"]
            if group is None:
                return not self._environment_id or any(t.get("target_id") == self._environment_id for t in centers)
            if not centers:
                # Legacy product-only jobs have no standard child ID. Use their
                # frozen scope only if it identifies exactly one current group.
                return bool(frozen) and all(uniquely_bound(entry) for entry in frozen)
            registered = {
                row["target_id"]: row.get("legacy_run_id") for row in run.get("target_runs", [])
                if row.get("product") == "vcenter"
            }
            for center in centers:
                owner = center.get("target_id")
                if owner not in members:
                    return False
                child = registered.get(owner)
                if child and child not in run_ids:
                    return False
                if not child and len(owner_groups.get(owner, ())) != 1:
                    return False
            return True

        runs = {key: run for key, run in data.get("runs", {}).items() if run and belongs(run)}
        linked = {
            target.get("target_id") for run in runs.values() for target in run.get("targets", [])
            if target.get("product") in {"nsx", "avi"}
        }
        if selected:
            visible = [target for target in targets if target.target_id == selected]
        elif group:
            visible = [
                target for target in targets if target.target_id in linked or uniquely_bound({
                    "owner_vcenter_id": getattr(target, "owner_vcenter_id", None),
                    "customer_id": target.customer_id, "site_id": target.site_id,
                })
            ]
        else:
            from vstacklens.products.model import belongs_to_environment
            env = next((item for item in archives if item.environment_id == self._environment_id), None)
            visible = [target for target in targets if env is None or belongs_to_environment(target, env)]
        result = {
            "targets": visible, "runs": runs,
            "rows": [row for row in data.get("rows", []) if row["run_id"] in runs],
        }
        self._group_product_cache = (scope, data, result)
        return result

    def _product_report_items(self):
        from vstacklens.application.inspection_service import ReportCenterItem

        self._integrated_report_runs = {}
        self._integrated_report_formats = {}
        data = self._group_product_data()
        result = []
        for row in data["rows"][:80]:
            run_id = row["run_id"]
            run = data["runs"][run_id]
            formats = self._available_product_reports(run_id, run)
            if not formats:
                continue
            self._integrated_report_runs[run_id] = run
            self._integrated_report_formats[run_id] = formats
            first = formats.get("HTML") or next(iter(formats.values()))
            targets = run.get("targets", [])
            customers = {target.get("customer_name", "") for target in targets}
            sites = {target.get("site_name", "") for target in targets}
            folder = Path(os.path.commonpath([str(path.parent) for path in formats.values()]))
            result.append(ReportCenterItem(
                run_id=run_id, report_path=first, report_dir=folder, payload_path=None,
                title=run.get("title", row.get("title", "综合巡检报告")),
                customer_name=" / ".join(sorted(customers)), site_name=" / ".join(sorted(sites)),
                assessment_time=run.get("finished_at") or run.get("started_at", ""),
                score=None, risk_summary={}, asset_summary={}, top_risks=[],
                history_summary="各产品状态与验证层级独立记录；无跨产品总分。",
                status=run.get("state", ""), report_type=self._product_run_kind(run), path_hint=str(first),
            ))
        return result

    def _is_product_report_item(self, item):
        return bool(item and item.run_id in getattr(self, "_integrated_report_runs", {}))

    def _product_target_summary_lines(self, run, modules):
        from vstacklens.desktop.environment_archive import project_product_target_run
        lines = []
        for module in modules:
            try:
                scoped_checks(module)
            except ValueError as exc:
                lines.append(f"{product_result_name(module)} · {module.get('target_name', '—')}：范围校验失败，{exc} 原始记录保留供核对。")
                continue
            summary = project_product_target_run(run, module["target_id"], product=module.get("product", ""),
                                                 customer_id=module.get("customer_id", ""))
            lines.append(f"{product_result_name(module)} · {module['target_name']}："
                         + summary["result_text"] + "；" + summary["report_text"])
        return lines

    def _product_report_selected(self, item):
        run = self._integrated_report_runs[item.run_id]
        self.report_detail.setPlainText("\n".join([f"任务：{self._short_task(item.run_id)}", f"完整任务 ID：{item.run_id}", f"综合任务状态：{execution_label(run.get('state', ''))}（不替代各目标阶段）",
            *self._product_target_summary_lines(run, run.get("modules", [])),
            "巡检范围按当次保存元数据展示；各目标阶段独立核对。",
        ]))
        self.delete_report_button.setEnabled(False)
        self.open_selected_report_button.setEnabled(bool(item.report_path and item.report_path.is_file()))
        self.open_selected_dir_button.setEnabled(item.report_dir.is_dir())
        self.report_copy_path_button.setEnabled(True)
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()


    def _merge_product_report_items(self, legacy_items):
        integrated = self._product_report_items()
        if self._product_scope_target_id:
            return sorted(integrated, key=lambda item: item.assessment_time or "", reverse=True)
        child_ids = {
            target["legacy_run_id"] for run in self._integrated_report_runs.values()
            for target in run.get("target_runs", []) if target.get("legacy_run_id")
        }
        items = [item for item in legacy_items if item.run_id not in child_ids]
        return sorted(items + integrated, key=lambda item: item.assessment_time or "", reverse=True)

    def _begin_exit(self):
        self._clear_product_credentials()
        return super()._begin_exit()
