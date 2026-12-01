"""Operate surface: inherited VStackLens theme, explicit staged planning.

The fixed step rail, live context and task-specific tables keep current state
visible. Only local planning and explicit read actions are exposed in batch one.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import threading

from PySide6.QtCore import Qt, QThread, Signal, QEvent
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import (QApplication, QCheckBox, QComboBox, QFormLayout, QFrame,
    QGridLayout, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton,
    QScrollArea, QSpinBox, QSplitter, QVBoxLayout, QWidget, QFileDialog, QHeaderView, QDialog, QDialogButtonBox,
    QTableWidget, QTableWidgetItem)

from vstacklens.desktop import theme
from vstacklens.desktop.ops_controls import EnvironmentPicker, ExecutionTargets, set_appearance
from ..checks.rules import hosts, size, supported
from ..fixtures import SCENARIOS, example_plan, load_scene
from ..model import Snapshot, clean, totals
from ..read_status import READ_FAILED, ReadFailure, require_read
from ..planning import build_plan, network_template
from ..planning.planner import capacity_change, switch_requirements, subnet
from ..planning.preparation import REQUIRED, RECOMMENDED, PARTIES
from ..executor.network_review import NETWORK_CHANGE
from ..store.repository import read_json
from .widgets import CheckCard, TONE_ROLE, ToneDelegate, label, pill, section, table, text_box
from .presentation import display_names, display_scope, readable, text as display_text

STEPS = ["连接 vCenter", "集群预检", "新主机", "地址规划与基础配置", "网络规划", "磁盘规划", "前置准备确认", "方案确认", "执行", "扩容后验收", "扩容记录"]


def navigation_text(index,name,status=""):
    group = "一、前置准备\n\n" if index == 0 else "二、自动配置与执行\n\n" if index == 8 else ""
    return group + f"{index+1}  {name}" + (f"\n     {status}" if status else "")


def local_time(value):
    try:
        stamp = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            stamp = stamp.replace(tzinfo=timezone.utc)
        return stamp.astimezone(timezone(timedelta(hours=8))).strftime("%Y-%m-%d %H:%M:%S 北京时间")
    except (TypeError, ValueError):
        return str(value or "未能读取")


class ReadWorker(QThread):
    progress = Signal(str, int, int)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, callback, secrets=()):
        super().__init__()
        self.callback = callback
        self.cancel_event = threading.Event()
        self.secrets = tuple(secrets)

    def run(self):
        try:
            result = self.callback(self)
            if not self.cancel_event.is_set():
                self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(str(clean(str(exc), self.secrets)))


class SimulationWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, callback, secrets=()):
        super().__init__()
        self.callback = callback
        self.secrets = secrets

    def run(self):
        try:
            self.completed.emit(self.callback())
        except Exception as exc:
            self.failed.emit(str(clean(str(exc), self.secrets)))


class ExpansionPanel(QWidget):
    simulation_updated = Signal(object)
    activity_changed = Signal()

    def __init__(self, controller=None, offline=None, *, embedded=False, environments=None, operation_guard=None):
        super().__init__()
        self.embedded = embedded
        self._environments = environments
        self._operation_guard = operation_guard
        self._closing = False
        self._observed_vcenter = None
        # Qt's Windows offscreen platform does not enumerate system fonts.
        # Register the installed Chinese font for repeatable offline screenshots.
        offscreen_fonts_missing = not embedded and not QFontDatabase.families()
        if offscreen_fonts_missing:
            font_path = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts" / "msyh.ttc"
            if font_path.is_file():
                QFontDatabase.addApplicationFont(str(font_path))
        if offscreen_fonts_missing and "Microsoft YaHei UI" in QFontDatabase.families():
            font = QFont("Microsoft YaHei UI")
            font.setPixelSize(theme.TYPOGRAPHY["body"])
            QApplication.instance().setFont(font)
        if controller is None:
            from ..controller import Controller
            controller = Controller()
        self.controller = controller
        self.reader = None
        self.worker = None
        self.simulation_worker = None
        self.engine = None
        self.real_execution = False
        self.final_confirmed = set()
        self.simulation_updated.connect(self.simulation_progress)
        self.page_index = 0
        self.visited = {0}
        self.dirty_after = None
        self.review_needed = set()
        self.discovery_snapshot = None
        self.vc_address = ""
        self.vc_username = ""
        self.vc_password = ""
        self.new_address = ""
        self.new_password = ""
        self.cluster_id = ""
        self.saved_label = "尚未保存"
        self.last_error = ""
        self.acceptance_data = None
        self.acceptance_baseline = None
        if not embedded:
            self.setWindowTitle("VStackLens · vSAN 新增主机节点 · 预检、规划与执行")
            self.resize(1480, 960)
            self.setMinimumSize(1060, 720)
        self._shell()
        if offline:
            self._load_scene(offline)
        else:
            self.render()

    @property
    def snapshot(self):
        return self.controller.snapshot

    @property
    def plan(self):
        return self.controller.plan

    def sync_theme(self):
        if self.embedded:
            self.update()
            return
        index = 1 if theme.current_theme() == "dark" else 0
        self.theme_combo.blockSignals(True)
        self.theme_combo.setCurrentIndex(index)
        self.theme_combo.blockSignals(False)
        self.change_theme(index)

    def event(self, event):
        result = super().event(event)
        if event.type() in (QEvent.StyleChange, QEvent.ApplicationPaletteChange) and "theme_combo" in self.__dict__:
            expected = 1 if theme.current_theme() == "dark" else 0
            if self.theme_combo.currentIndex() != expected:
                self.sync_theme()
        return result

    def _shell(self):
        root = QWidget()
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        top = QFrame()
        top.setObjectName("topBar")
        top_layout = QHBoxLayout(top)
        top_layout.setContentsMargins(20, 12, 20, 12)
        if not self.embedded:
            top_layout.addWidget(label("VStackLens  /  vSAN 新增主机节点", title=True))
        top_layout.addStretch()
        if not self.embedded:
            self.theme_combo = QComboBox()
            self.theme_combo.addItems(["浅色", "深色"])
            self.theme_combo.setCurrentIndex(1 if theme.current_theme() == "dark" else 0)
            self.theme_combo.currentIndexChanged.connect(self.change_theme)
        for title, callback in (("打开存档", self.open_archive), ("保存存档", self.save_archive),
                                 ("打开方案", self.open_plan), ("保存方案", self.save_plan), ("确认人", self.change_operator), ("设置", self.read_settings)):
            button = QPushButton(title)
            button.clicked.connect(callback)
            top_layout.addWidget(button)
        if not self.embedded:
            top_layout.addWidget(self.theme_combo)
        outer.addWidget(top)
        self.context = label("")
        self.context.setContentsMargins(20, 9, 20, 9)
        outer.addWidget(self.context)
        self.banner = label("第 1 批 · 只读预检与规划")
        self.banner.setContentsMargins(20, 8, 20, 8)
        outer.addWidget(self.banner)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        self.navigation = QListWidget()
        self.navigation.setObjectName("moduleNav")
        self.navigation.setFixedWidth(222)
        self.navigation.setItemDelegate(ToneDelegate(self.navigation))
        for i, name in enumerate(STEPS):
            self.navigation.addItem(navigation_text(i,name))
        self.navigation.currentRowChanged.connect(self.navigate)
        body.addWidget(self.navigation)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        body.addWidget(self.scroll, 1)
        outer.addLayout(body, 1)
        footer = QFrame()
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(20, 12, 20, 12)
        self.previous = QPushButton("上一步")
        self.previous.clicked.connect(lambda: self.show_page(self.page_index - 1))
        self.refresh = QPushButton("重新读取")
        self.refresh.clicked.connect(self.reread)
        self.cancel = QPushButton("取消读取")
        self.cancel.clicked.connect(self.cancel_read)
        self.cancel.hide()
        self.footer_status = label("")
        self.next = QPushButton("下一步")
        self.next.setObjectName("primaryButton")
        self.next.clicked.connect(lambda: self.show_page(self.page_index + 1))
        for widget in (self.previous, self.refresh, self.cancel):
            footer_layout.addWidget(widget)
        footer_layout.addWidget(self.footer_status, 1)
        footer_layout.addWidget(self.next)
        outer.addWidget(footer)
        panel_layout = QVBoxLayout(self)
        panel_layout.setContentsMargins(0, 0, 0, 0)
        panel_layout.addWidget(root)
        if not self.embedded:
            self.change_theme(self.theme_combo.currentIndex())

    def change_theme(self, index):
        if not self.embedded:
            self.setStyleSheet(theme.set_theme("dark" if index else "light"))

    def render(self, *args, **kwargs):
        if args or kwargs:
            return super().render(*args, **kwargs)
        self._display_names = display_names(self.engine.snapshot if self.engine else self.snapshot)
        with display_scope(self._display_names):
            self._render()

    def display(self, value):
        return readable(value, getattr(self, "_display_names", display_names(self.snapshot)))

    def _render(self):
        self.validation_panel = None
        self.start_execution_button = None
        old = self.scroll.takeWidget()
        position = self.scroll.verticalScrollBar().value()
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(24, 18, 24, 22)
        layout.setSpacing(12)
        layout.addWidget(label("一、前置准备" if self.page_index < 8 else "二、自动配置与执行", tone="subtext"))
        self.address_fields = {}
        self.address_sources = {}
        self.vmk_fields = {}
        title = label(STEPS[self.page_index])
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        methods = [self.connection_page, self.cluster_page, self.host_page, self.base_page,
                   self.network_page, self.disk_page, self.manual_page, self.review_page,
                   self.execution_page, self.acceptance_page, self.records_page]
        methods[self.page_index](layout)
        layout.addStretch()
        self.scroll.setWidget(page)
        if old:
            old.deleteLater()
        self.scroll.verticalScrollBar().setValue(position)
        self.navigation.blockSignals(True)
        self.navigation.setCurrentRow(self.page_index)
        self.navigation.blockSignals(False)
        self.update_context()
        self.update_footer()

    def update_context(self):
        s = self.snapshot
        vc = s.origin.get("vcenter", "尚未连接") if s else "尚未连接"
        cluster = s.get("cluster.identity", {}).get("name", "尚未选择") if s else "尚未选择"
        host = s.origin.get("new_host", "尚未添加") if s else "尚未添加"
        self.context.setText(f"vCenter  {vc}    /    集群  {cluster}    /    新主机  {host}    /    {self.saved_label}")
        mode = s.origin.get("mode") if s else None
        if not s:
            self.banner.setText("只读连接与规划 · 读取后可登记允许执行的 vCenter")
            tone = "primary"
        elif mode == "offline":
            self.banner.setText(f"离线演练 · {s.origin.get('scenario_label', s.origin.get('scenario'))} · 全部为合成数据，不连接环境")
            tone = "warning"
        elif mode == "archive":
            archive_name = s.origin.get("archive_file") or (Path(s.origin.get("archive_path") or s.origin.get("archive")).name if s.origin.get("archive_path") or s.origin.get("archive") else "JSON 存档")
            self.banner.setText(f"存档回放：{archive_name}    读取时间 {local_time(s.captured_at)}")
            tone = "warning"
        else:
            reason = self.insurance_reason()
            self.banner.setText("真实连接 · " + (reason or "执行目标保险已通过；开始执行前仍需确认方案"))
            tone = "primary"
        set_appearance(self.banner, "opsTone", tone)

    def page_findings(self, index=None):
        index = self.page_index if index is None else index
        findings = self.controller.findings
        if index == 1:
            return [f for f in findings if f.code.startswith("C-")]
        if index == 2:
            return [f for f in findings if f.code.startswith("H-")]
        if index == 3:
            return [f for f in findings if f.code in ("P-09", "P-10") or f.code.startswith("P-02")]
        if index == 4:
            return [f for f in findings if f.code.startswith(("P-01", "P-02", "P-03", "P-04", "P-08", "N-"))]
        if index == 5:
            return [f for f in findings if f.code.startswith(("P-05", "P-06", "P-07"))]
        return findings if index == 7 else []

    def gate(self, index):
        if self.worker and self.worker.isRunning():
            return "正在读取，请等待或取消"
        if index in (8, 9, 10):
            return ""
        if self.controller.read_failure:
            return self.controller.read_failure
        if not self.snapshot:
            return "请先连接 vCenter、打开存档或选择离线场景"
        if self.controller.needs_refresh:
            return "打开的方案需要重新读取并重跑检查后才能继续"
        if index == 0:
            if not self.snapshot.get("cluster.identity"):
                return "请选择目标集群并读取环境"
            if not supported(self.snapshot.get("vc.about", {}).get("version")):
                return "vCenter 版本不支持或未能读取"
        findings = self.page_findings(index)
        if index == 2 and (dns := self._linked_dns_finding()):
            # The combined confirmation belongs after address planning. The
            # original H-11 requirement still applies at review and execution.
            findings = [item for item in findings if item.code != dns.code]
        pending = self.controller.pending(findings)
        blocks = sum(f.grade == "block" for f in pending)
        confirms = sum(f.grade == "confirm" for f in pending)
        if blocks or confirms:
            return f"还有 {blocks} 项阻断，{confirms} 项待确认"
        if index == 6:
            waiting = self.controller.missing_preparation()
            if waiting:
                return f"还有 {len(waiting)} 项必须确认待核实："+"、".join(m["action"] for m in waiting)
        return ""

    def update_footer(self):
        reason = self.gate(self.page_index)
        if self.page_index == 8 and self.engine is not None:
            state = self.engine.status
            reason = {"failed": f"模拟执行停止在第 {self.engine.current_step} 步，请处理后重试", "blocked": "模拟执行被阻断，请核对检查结果", "waiting_confirmation": "等待逐项确认或重新核对方案", "waiting_manual": "等待人工步骤完成并读回核实", "waiting_exit": "第 13 步已完成，等待单独确认退出维护模式", "paused": "模拟执行已暂停", "completed": "模拟执行和验收已完成", "rolled_back": "模拟撤销已完成"}.get(state, reason)
            if self.engine.undo_started():
                progress = self.engine.undo_progress()
                reason = ("撤销进行中" if self.simulation_worker and self.simulation_worker.isRunning() else progress["label"]) + "；" + progress["summary"]
        if self.real_execution:
            reason = reason.replace("模拟", "")
        self.footer_status.setText(reason or ("规划有修改，本页需重新核对" if self.page_index in self.review_needed else "本页已核对，可继续"))
        self.previous.setEnabled(0 < self.page_index < 9)
        self.next.setVisible(self.page_index < 7)
        self.next.setEnabled(not reason)
        running = bool(self.worker and self.worker.isRunning())
        self.refresh.setEnabled(bool(self.snapshot) and not running)
        self.cancel.setVisible(running)
        for index, name in enumerate(STEPS):
            item = self.navigation.item(index)
            if index == 8:
                state = self.engine.status if self.engine else "未开始"
                item.setText(navigation_text(index,name,self.simulation_status(state)))
                continue
            if index >= 9:
                item.setText(f"·  {name}")
                continue
            pending = self.controller.pending(self.page_findings(index)) if self.snapshot else []
            if any(f.grade == "block" for f in pending):
                status, color = "有阻断", "danger"
            elif pending:
                status, color = "待确认", "warning"
            elif index == 6 and self.controller.missing_preparation():
                status, color = "待确认", "warning"
            elif index in self.review_needed:
                status, color = "需重新核对", "warning"
            elif index in self.visited and self.snapshot:
                status, color = "完成", "success"
            else:
                status, color = "未开始", "subtext"
            if self.engine and 1 <= index <= 7:
                states = {row["number"]: row.get("status") for row in self.engine.steps}
                dependency = {1: [], 2: [3], 3: [4, 5, 6], 4: [7, 8], 5: [12], 6: [1, 9], 7: []}[index]
                selected = [states.get(step, "未开始") for step in dependency]
                if self.engine.status == "blocked" and index == 1:
                    status, color = "有阻断", "danger"
                elif any(value in ("失败", "failed", "blocked") for value in selected):
                    status, color = "有阻断", "danger"
                elif any(value in ("进行中", "running") for value in selected):
                    status, color = "进行中", "primary"
                elif any(value in ("等待确认", "等待人工") for value in selected):
                    status, color = "待确认", "warning"
                elif not selected or all(value in ("完成", "跳过", "completed", "skipped") for value in selected):
                    status, color = "完成", "success"
                else:
                    status, color = "待执行", "subtext"
            item.setText(navigation_text(index,name,status))
            item.setData(TONE_ROLE, color)

    def navigate(self, index):
        if index >= 0:
            self.show_page(index)

    def show_page(self, index, force=False):
        if not 0 <= index < len(STEPS):
            return False
        if not force and index < 8 and index not in (0, 6) and index > self.page_index:
            for stage in range(index):
                if stage == 6 and index <= 6:
                    continue
                reason = self.gate(stage)
                if reason:
                    self.footer_status.setText(f"{STEPS[stage]}：{reason}")
                    self.navigation.blockSignals(True)
                    self.navigation.setCurrentRow(self.page_index)
                    self.navigation.blockSignals(False)
                    return False
        self.page_index = index
        self.visited.add(index)
        if not self.gate(index):
            self.review_needed.discard(index)
        self.scroll.verticalScrollBar().setValue(0)
        self.render()
        return True

    def changed(self, stage):
        self.saved_label = "有未保存的修改"
        self.dirty_after = stage if self.dirty_after is None else min(self.dirty_after, stage)
        self.review_needed.update(range(stage + 1, 8))
        self.controller.evaluate()
        if self.engine:
            self.engine.plan = deepcopy(self.plan)
        if self.validation_panel is not None:
            while self.validation_panel.count():
                item = self.validation_panel.takeAt(0)
                if item.widget():
                    item.widget().deleteLater()
                elif item.layout():
                    self._clear_layout(item.layout())
            self._fill_cards(self.validation_panel, self.page_findings())
        self.update_context()
        self.update_footer()

    def summary(self, layout, findings):
        counts = totals(findings)
        row = QHBoxLayout()
        for title, grade in (("阻断", "block"), ("需确认", "confirm"), ("未能检查", "confirm"), ("通过", "pass")):
            row.addWidget(pill(f"{title}  {counts[title]} 项", grade))
        row.addStretch()
        layout.addLayout(row)

    def cards(self, layout, findings):
        container = QWidget()
        panel = QVBoxLayout(container)
        panel.setContentsMargins(0, 0, 0, 0)
        panel.setSpacing(10)
        self._fill_cards(panel, findings)
        layout.addWidget(container)
        self.validation_panel = panel

    def _clear_layout(self, layout):
        while layout.count():
            item = layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
            elif item.layout():
                self._clear_layout(item.layout())

    def _fill_cards(self, layout, findings):
        self.summary(layout, findings)
        dns = self._linked_dns_finding() if self.page_index == 2 else None
        for finding in findings:
            saved = self.controller.confirmations.get(finding.code, {})
            linked = dns is not None and finding.code == dns.code
            card = CheckCard(finding, self.controller.is_confirmed(finding), saved.get("note", ""), can_confirm=not linked)
            if linked:
                message = "已确认" if self.controller.is_confirmed(finding) else "在前置准备页与 DNS 正反向记录一并确认"
                card.layout().addWidget(label(message))
            card.confirmation.connect(self.confirm)
            card.reread.connect(self.reread)
            layout.addWidget(card)

    def _linked_dns_finding(self):
        finding = next((item for item in self.controller.findings if item.code == "H-11" and item.grade == "confirm"), None)
        if finding and any(step["id"] == "dns_records" for step in self.controller.manuals()):
            return finding
        return None

    def confirm(self, code, checked, note):
        self.controller.confirm(code, checked, note)
        self.saved_label = "有未保存的确认"
        self.update_context()
        self.update_footer()

    def empty(self, layout):
        if not self.snapshot:
            layout.addWidget(label("请先连接 vCenter，或打开存档、选择离线演练场景。"))
            return True
        return False

    def connection_page(self, layout):
        layout.addWidget(label("连接 vCenter 后选择目标集群。也可以打开真实读取存档，或用合成场景离线演练。"))
        form = QFormLayout()
        self.address_edit = QLineEdit(self.vc_address)
        self.user_edit = QLineEdit(self.vc_username)
        self.password_edit = QLineEdit(self.vc_password)
        self.password_edit.setEchoMode(QLineEdit.Password)
        for field in (self.address_edit, self.user_edit):
            field.textEdited.connect(self.password_edit.clear)
        if self._environments is not None:
            def fill(address, username):
                self.address_edit.setText(address)
                self.user_edit.setText(username)
                self.password_edit.clear()
            self.environment_picker = EnvironmentPicker(self._environments, fill)
            form.addRow("环境档案", self.environment_picker)
        for title, field in (("vCenter 地址", self.address_edit), ("账号", self.user_edit), ("密码", self.password_edit)):
            form.addRow(title, field)
        layout.addLayout(form)
        connect = QPushButton("连接并读取集群列表")
        connect.setObjectName("primaryButton")
        connect.clicked.connect(self.discover)
        layout.addWidget(connect, alignment=Qt.AlignLeft)
        from ..executor.insurance import normalize_address

        repository = self.controller.repository
        self.execution_targets = ExecutionTargets(
            lambda: [(row["address"], row["instance_uuid"]) for row in repository.allowed_vcenters],
            lambda entries: repository.save_allowed_vcenters(
                [{"address": address, "instance_uuid": uuid} for address, uuid in entries]),
            normalize_address,
            lambda: not (self._closing or self.operation_active() or self.worker is not None),
        )
        if self.reader is not None and self._observed_vcenter:
            self.execution_targets.set_target(*self._observed_vcenter)
        self.execution_targets.changed.connect(self.update_context)
        self.execution_targets.changed.connect(self.update_footer)
        layout.addWidget(self.execution_targets)
        if self.last_error:
            layout.addWidget(pill(self.last_error, "block"))
        if self.snapshot:
            about = (self.discovery_snapshot or self.snapshot).get("vc.about", {})
            layout.addWidget(label(f"vCenter {about.get('version', '未能读取')}  Build {about.get('build', '未能读取')}"))
            form = QFormLayout()
            self.cluster_combo = QComboBox()
            catalog = self.discovery_snapshot or self.snapshot
            for dc in catalog.get("vc.inventory", {}).get("datacenters", []):
                for cluster in dc.get("clusters", []):
                    enabled = cluster.get("vsan_enabled") is True
                    self.cluster_combo.addItem(f"{dc.get('name')} → {cluster.get('name')}  /  {cluster.get('host_count', 0)} 台主机  /  vSAN {'已开启' if enabled else '未开启'}", cluster.get("id"))
                    if not enabled:
                        self.cluster_combo.model().item(self.cluster_combo.count() - 1).setEnabled(False)
            selected = self.cluster_combo.findData(self.cluster_id or self.snapshot.get("cluster.identity", {}).get("id"))
            if selected >= 0:
                self.cluster_combo.setCurrentIndex(selected)
            form.addRow("目标集群", self.cluster_combo)
            layout.addLayout(form)
            read = QPushButton("读取目标集群环境")
            read.clicked.connect(self.read_selected_cluster)
            read.setEnabled(supported(about.get("version")))
            layout.addWidget(read, alignment=Qt.AlignLeft)
        layout.addWidget(section("离线演练", "场景使用与真实存档相同的数据格式；不会连接 vCenter 或 ESXi。"))
        row = QHBoxLayout()
        self.scene_combo = QComboBox()
        for name, title in SCENARIOS.items():
            self.scene_combo.addItem(title, name)
        if self.snapshot and self.snapshot.origin.get("scenario"):
            self.scene_combo.setCurrentIndex(self.scene_combo.findData(self.snapshot.origin["scenario"]))
        row.addWidget(self.scene_combo, 1)
        load = QPushButton("载入场景")
        load.clicked.connect(lambda: self._load_scene(self.scene_combo.currentData()))
        row.addWidget(load)
        layout.addLayout(row)

    def cluster_page(self, layout):
        if not self.empty(layout):
            self.cards(layout, self.page_findings())

    def host_page(self, layout):
        if self.empty(layout):
            return
        form = QFormLayout()
        self.new_address_edit = QLineEdit(self.new_address or self.snapshot.origin.get("new_host", ""))
        self.new_password_edit = QLineEdit(self.new_password)
        self.new_password_edit.setEchoMode(QLineEdit.Password)
        form.addRow("新主机管理 IP／主机名", self.new_address_edit)
        form.addRow("root 密码", self.new_password_edit)
        layout.addLayout(form)
        connect = QPushButton("连接新主机并只读检查")
        connect.clicked.connect(self.read_new_host)
        layout.addWidget(connect, alignment=Qt.AlignLeft)
        reconnect = QPushButton("重新连接（只重读新主机）")
        reconnect.clicked.connect(self.reconnect_new_host)
        layout.addWidget(reconnect, alignment=Qt.AlignLeft)
        layout.addWidget(label(f"新主机读取超时：{self.controller.repository.read_timeout} 秒，可在“读取设置”调整。"))
        self.cards(layout, self.page_findings())
        self.host_comparison(layout)

    def change_reference(self, host_id):
        if not host_id or host_id == self.plan.get("template_host"):
            return
        replacement = build_plan(self.snapshot, host_id)
        current_ips = {role: v.get("ip", "") for role, v in self.plan.get("network", {}).get("vmks", {}).items()}
        self.plan["template_host"] = host_id
        self.plan["network"] = replacement["network"]
        for role, value in current_ips.items():
            if role in self.plan["network"]["vmks"]:
                self.plan["network"]["vmks"][role]["ip"] = value
        self.changed(4)
        self.render()

    def edit_uplink(self, index, key, value):
        uplink = self.plan["network"]["uplinks"][index]
        uplink[key] = value
        if key == "role":
            switch = next((sw for sw in self.plan["network"]["switches"] if sw.get("name") == uplink.get("switch")), None)
            if switch:
                for role in ("active", "standby", "unused"):
                    switch.setdefault("teaming", {})[role] = [u.get("name") for u in self.plan["network"]["uplinks"] if u.get("switch") == switch.get("name") and u.get("role") == role]
        self.changed(4)

    def edit_teaming(self, index, value):
        self.plan["network"]["switches"][index].setdefault("teaming", {})["policy"] = value
        self.changed(4)

    def edit_vmk(self, role, key, value):
        self.plan["network"]["vmks"][role][key] = value
        self.changed(4)
        field = getattr(self, "vmk_fields", {}).get((role, key))
        if field and key != "ip":
            template = network_template(self.snapshot, self.plan.get("template_host", ""))
            services = self.plan["network"]["vmks"][role].get("roles") or [role]
            original = next((v for v in template.get("vmks", []) if set(services) <= set(v.get("roles", []))), {})
            different = value != original.get(key)
            set_appearance(field, "opsModified", different)
            field.setToolTip("和现有节点不一致，需要确认" if different else "来自现有节点模板")

    def use_suggestion(self, role, value):
        self.edit_vmk(role, "ip", value)
        self.render()

    def disk_page(self, layout):
        if self.empty(layout):
            return
        layout.addWidget(section("现有节点磁盘组模板"))
        template_rows = []
        for h in hosts(self.snapshot):
            groups = self.snapshot.get(f"host.{h}.disk_groups", [])
            for index, group in enumerate(groups, 1):
                cache = group.get("cache", {})
                capacities = group.get("capacity", [])
                template_rows.append([self.snapshot.get(f"host.{h}.identity", {}).get("name", h), f"{index} / 共 {len(groups)} 个", f"{cache.get('model', '未能读取')} / {size(cache.get('size_bytes'))}", f"{len(capacities)} 块", "、".join(size(d.get("size_bytes")) for d in capacities)])
        layout.addWidget(table(["节点", "磁盘组", "缓存盘", "容量盘数", "容量盘容量"], template_rows))
        panes = QHBoxLayout()
        left, right = QWidget(), QWidget()
        left_layout, right_layout = QVBoxLayout(left), QVBoxLayout(right)
        left_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(label("新主机磁盘清单", title=True))
        disks = self.snapshot.get("new.disks", [])
        rows = [[d.get("id"), f"{d.get('vendor', '')} {d.get('model', '')}", size(d.get("size_bytes")), "SSD" if d.get("ssd") else "HDD" if d.get("ssd") is False else "未能读取", d.get("serial"), "是" if d.get("local") else "否" if d.get("local") is False else "未能读取", d.get("eligibility_state") or "未能读取", "、".join(d.get("reasons", [])) or ("启动盘" if d.get("boot") else "已有分区" if d.get("partitions") else "已有 VMFS" if d.get("vmfs") else "vSAN 已使用" if d.get("claimed") else "可规划" if d.get("eligible") else "资格未能检查")] for d in disks]
        self.disk_table = table(["设备标识", "厂商／型号", "容量", "类型", "序列号", "本地盘", "vSAN 资格", "原因"], rows, max_height=420)
        for index, disk in enumerate(disks):
            if not self.disk_usable(disk):
                for column in range(self.disk_table.columnCount()):
                    self.disk_table.item(index, column).setData(TONE_ROLE, "subtext")
        left_layout.addWidget(self.disk_table)
        cleanup = QPushButton("为选中磁盘生成人工清理步骤")
        cleanup.clicked.connect(self.add_cleanup)
        left_layout.addWidget(cleanup, alignment=Qt.AlignLeft)
        left_layout.addWidget(label("有分区或旧 vSAN 信息的盘只能生成清理指引。清理会删除盘上数据；软件不执行清理，启动盘不生成清理步骤。"))
        right_layout.addWidget(label("磁盘组编排", title=True))
        for index, group in enumerate(self.plan.get("disk_groups", [])):
            frame = QFrame()
            frame.setObjectName("checkCard")
            group_layout = QVBoxLayout(frame)
            row = QHBoxLayout()
            row.addWidget(label(f"磁盘组 {index + 1}", title=True), 1)
            delete = QPushButton("移除此组")
            delete.clicked.connect(lambda _, i=index: self.remove_group(i))
            row.addWidget(delete)
            group_layout.addLayout(row)
            cache_combo = QComboBox()
            cache_combo.addItem("请选择 SSD 缓存盘", "")
            other_used = {g.get("cache") for i, g in enumerate(self.plan.get("disk_groups", [])) if i != index}
            other_used.update(d for i, g in enumerate(self.plan.get("disk_groups", [])) if i != index for d in g.get("capacity", []))
            for disk in disks:
                if self.disk_usable(disk) and disk.get("ssd"):
                    cache_combo.addItem(f"{disk['id']} / {size(disk.get('size_bytes'))}", disk["id"])
                    if disk["id"] in other_used:
                        cache_combo.model().item(cache_combo.count() - 1).setEnabled(False)
            cache_combo.setCurrentIndex(max(0, cache_combo.findData(group.get("cache", ""))))
            cache_combo.activated.connect(lambda _, i=index, c=cache_combo: self.edit_cache(i, c.currentData()))
            group_layout.addWidget(label("缓存盘（1 块 SSD）"))
            group_layout.addWidget(cache_combo)
            capacities = QListWidget()
            capacities.setMinimumHeight(140)
            capacities.setMaximumHeight(210)
            all_flash = self.snapshot.get("cluster.settings", {}).get("all_flash")
            for disk in disks:
                item = QListWidgetItem(f"{disk['id']} / {size(disk.get('size_bytes'))}")
                item.setData(Qt.UserRole, disk["id"])
                item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                item.setCheckState(Qt.Checked if disk["id"] in group.get("capacity", []) else Qt.Unchecked)
                allowed = self.disk_usable(disk) and disk.get("ssd") is all_flash and disk["id"] != group.get("cache") and disk["id"] not in other_used
                if not allowed:
                    item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
                    item.setToolTip("不可用、类型不符、被用作缓存盘或已属于其他磁盘组")
                capacities.addItem(item)
            capacities.itemChanged.connect(lambda item, i=index, c=capacities: self.edit_capacity(i, c))
            group_layout.addWidget(label("容量盘（1～7 块）"))
            group_layout.addWidget(capacities)
            right_layout.addWidget(frame)
        add = QPushButton("添加磁盘组")
        add.clicked.connect(self.add_group)
        right_layout.addWidget(add, alignment=Qt.AlignLeft)
        right_layout.addStretch()
        panes.addWidget(left, 3)
        panes.addWidget(right, 2)
        layout.addLayout(panes)
        domains = self.snapshot.get("cluster.settings", {}).get("fault_domains", [])
        if domains:
            form = QFormLayout()
            domain = QComboBox()
            domain.addItem("请选择新主机的故障域", "")
            for row in domains:
                domain.addItem(row["name"], row["name"])
            domain.setCurrentIndex(max(0, domain.findData(self.plan.get("fault_domain", ""))))
            domain.currentIndexChanged.connect(lambda: self.set_plan("fault_domain", domain.currentData(), 5))
            form.addRow("新主机故障域", domain)
            layout.addLayout(form)
        capacity = capacity_change(self.snapshot, self.plan)
        layout.addWidget(section("裸容量变化", f"集群 {size(capacity['before'])} → {size(capacity['after'])}；新主机增加 {size(capacity['added'])}。{capacity['note']}"))
        if self.snapshot.get("cluster.settings", {}).get("auto_claim"):
            layout.addWidget(pill("加入集群后会自动认领所有可用盘，可能和规划不一致。请在 C-16 中确认。", "confirm"))
        self.cards(layout, self.page_findings())

    @staticmethod
    def disk_usable(disk):
        return disk.get("eligible") is True and not any(disk.get(key) for key in ("boot", "partitions", "vmfs", "claimed"))

    def add_cleanup(self):
        disks = self.snapshot.get("new.disks", [])
        rows = sorted({item.row() for item in self.disk_table.selectedItems()})
        selected = self.plan.setdefault("cleanup_disk_ids", [])
        added = []
        for row in rows:
            disk = disks[row]
            if disk.get("boot") is False and (disk.get("partitions") or disk.get("claimed") or disk.get("vmfs")) and disk["id"] not in selected:
                selected.append(disk["id"])
                added.append(disk["id"])
        unknown = [disks[row]["id"] for row in rows if disks[row].get("boot") is None]
        boots = [disks[row]["id"] for row in rows if disks[row].get("boot") is True]
        if added:
            self.changed(5)
        message = f"已生成 {len(added)} 项人工清理步骤。" if added else "未生成清理步骤。"
        if unknown:
            message += "无法排除启动盘，未生成：" + "、".join(unknown) + "。"
        if boots:
            message += "确定为启动盘，未生成：" + "、".join(boots) + "。"
        if not added and not unknown and not boots:
            message += "请选择有分区或旧 vSAN 信息、且能确认不是启动盘的磁盘。"
        self.footer_status.setText(message)

    def add_group(self):
        self.plan.setdefault("disk_groups", []).append({"cache": "", "capacity": []})
        self.changed(5)
        self.render()

    def remove_group(self, index):
        self.plan["disk_groups"].pop(index)
        self.changed(5)
        self.render()

    def edit_cache(self, index, value):
        self.plan["disk_groups"][index]["cache"] = value
        if value in self.plan["disk_groups"][index].get("capacity", []):
            self.plan["disk_groups"][index]["capacity"].remove(value)
        self.changed(5)
        self.render()

    def edit_capacity(self, index, widget):
        self.plan["disk_groups"][index]["capacity"] = [widget.item(i).data(Qt.UserRole) for i in range(widget.count()) if widget.item(i).checkState() == Qt.Checked]
        self.changed(5)

    def manual_page(self, layout):
        if self.empty(layout):
            return
        if self.controller.read_failure:
            layout.addWidget(label(self.controller.read_failure))
            return
        steps = self.controller.preparation()
        dns = self._linked_dns_finding()
        self.preparation_fields = {}
        for stage,tier,title,subtitle in (("before",REQUIRED,"必须确认","客户或工程师确认，或软件已自动核实后，才可开始执行。"),("before",RECOMMENDED,"建议确认","建议项只记录，未确认不会阻断开始执行。"),("during",None,"自动配置中途要做","管理网迁移等中途步骤沿用原流程。")):
            layout.addWidget(section(title,subtitle))
            rows = [row for row in steps if row.get("stage") == stage and (tier is None or row.get("tier",REQUIRED) == tier)]
            if not rows:
                layout.addWidget(label("当前没有此类人工步骤。"))
            for row in rows:
                frame = QFrame()
                frame.setObjectName("checkCard")
                card = QVBoxLayout(frame)
                card.setContentsMargins(16, 12, 16, 12)
                card.addWidget(label(row.get("action"), title=True))
                current, impact = row.get("current"), row.get("why")
                if current == impact:
                    current = None
                for heading, value in (("对象", row.get("target")), ("现状", current), ("为什么影响扩容", impact), ("怎么处理", row.get("how"))):
                    if not value:
                        continue
                    card.addWidget(label(f"{heading}：{value}"))
                if row["id"] == "dns_records" and dns is not None:
                    card.addWidget(label(f"{dns.code} {dns.title} · {dns.current}"))
                    card.addWidget(label(dns.requirement))
                if row.get("software_hint"):
                    card.addWidget(label(row["software_hint"]))
                    check = QPushButton("按规划核对本机 DNS（提示）")
                    check.setEnabled(bool(self.reader and self.is_live_snapshot() and hasattr(self.reader,"resolve_planned_dns")))
                    check.clicked.connect(self.check_planned_dns)
                    card.addWidget(check,alignment=Qt.AlignLeft)
                state = row["confirmation"]
                card.addWidget(pill(state.get("label", "待确认"), "pass" if row["satisfied"] else "confirm" if tier != RECOMMENDED else "info"))
                if state.get("at"):
                    card.addWidget(label(f"{state.get('detail', '')}  {state.get('operator', '')}  {local_time(state.get('at'))}"))
                fields = QHBoxLayout()
                party = QComboBox()
                party.addItems(list(PARTIES))
                party.setCurrentText(state.get("confirmation_party") or "工程师")
                operator = QLineEdit(state.get("operator") if not state.get("automatic") and state.get("operator") else self.controller.repository.operator)
                note = QLineEdit(state.get("note", ""))
                operator.setPlaceholderText("填写确认人")
                note.setPlaceholderText("备注（可选）")
                fields.addWidget(label("确认方")); fields.addWidget(party)
                fields.addWidget(label("确认人")); fields.addWidget(operator)
                fields.addWidget(label("备注")); fields.addWidget(note,1)
                card.addLayout(fields)
                self.preparation_fields[row["id"]] = (party,operator,note)
                button_text = "确认 DNS 记录和主机名" if row["id"] == "dns_records" and dns is not None else (
                    "确认已准备" if row["verification"].startswith("manual:") or row["verification"] == "address_probe" else "已完成，去核实"
                )
                button = QPushButton(button_text)
                button.setEnabled(not state.get("automatic"))
                button.clicked.connect(lambda _, key=row["id"],p=party,o=operator,n=note: self.verify_manual(key,p.currentText(),o.text().strip(),n.text().strip()))
                card.addWidget(button, alignment=Qt.AlignLeft)
                layout.addWidget(frame)

    def review_page(self, layout):
        if self.empty(layout):
            return
        layout.addWidget(label(f"方案 {self.plan.get('id')}；目标 {self.plan.get('target', {}).get('name')}；新主机 {self.plan.get('new_host')}。{self.saved_label}"))
        pending = self.controller.pending(self.controller.findings)
        if pending:
            layout.addWidget(pill(f"还有 {sum(f.grade == 'block' for f in pending)} 项阻断、{sum(f.grade == 'confirm' for f in pending)} 项未确认；方案仅供查看。", "block" if any(f.grade == "block" for f in pending) else "confirm"))
        layout.addWidget(section("基础配置、网络、磁盘与许可"))
        base = self.plan.get("base", {})
        license_row = next((row for row in self.snapshot.get("vc.licenses", []) if row.get("id") == self.plan.get("license_id")), {})
        layout.addWidget(table(["配置项", "规划值"], [["主机名／域名", f"{base.get('hostname') or '未填写'} / {base.get('domain') or '未填写'}"], ["DNS 服务器", base.get("dns_servers")], ["DNS 搜索域", base.get("search_domains")], ["NTP 服务器", base.get("ntp_servers")], ["ESXi 许可", license_row.get("name") or "未选择／未能读取"], ["故障域", self.plan.get("fault_domain") or "未配置／未选择"]], max_height=240))
        network = self.plan.get("network", {})
        layout.addWidget(table(["vmk 服务", "IP／掩码", "网关", "端口组／交换机", "VLAN／MTU", "TCP/IP 栈"], [[" + ".join(v.get("roles") or [key]), f"{v.get('ip') or '未填写'} / {v.get('mask') or '未填写'}", v.get("gateway") or "无", f"{v.get('portgroup')} / {v.get('switch')}", f"{v.get('vlan')} / {v.get('mtu')}", v.get("tcpip_stack")] for key, v in network.get("vmks", {}).items()]))
        layout.addWidget(table(["上联位置", "新主机网卡", "角色"], [[row.get("slot"), row.get("selected_nic"), row.get("role")] for row in network.get("uplinks", [])]))
        layout.addWidget(table(["磁盘组", "缓存盘", "容量盘"], [[f"第 {index} 组", row.get("cache"), row.get("capacity")] for index, row in enumerate(self.plan.get("disk_groups", []), 1)]))
        confirms = [f for f in self.controller.findings if f.grade == "confirm"]
        layout.addWidget(section("所有需确认项"))
        layout.addWidget(table(["编号／检查项", "现状", "确认状态", "确认人／时间", "备注"], [[f"{f.code} {f.title}", f.current, "已确认" if self.controller.is_confirmed(f) else "待确认", f"{self.controller.confirmations.get(f.code, {}).get('operator', '')}\n{local_time(self.controller.confirmations.get(f.code, {}).get('at'))}", self.controller.confirmations.get(f.code, {}).get("note", "")] for f in confirms], max_height=300))
        layout.addWidget(section("前置准备确认及中途人工步骤"))
        prepared = sorted(self.controller.preparation(),key=lambda row:0 if row.get("tier") == REQUIRED else 1 if row.get("tier") == RECOMMENDED else 2)
        prepared_rows = []
        for row in prepared:
            state = row["confirmation"]
            who_time = str(state.get("operator") or "未填写") + ("\n"+local_time(state["at"]) if state.get("at") else "")
            prepared_rows.append(["执行中途" if row["stage"] == "during" else "建议确认" if row.get("tier") == RECOMMENDED else "必须确认",row.get("target"),row.get("action"),state.get("label"),"自动核实" if state.get("automatic") else state.get("confirmation_party") or "未填写",who_time,state.get("note") or "—"])
        confirmations = table(["档位／阶段", "对象", "准备事项", "状态", "确认方", "确认人／时间", "备注"],prepared_rows,max_height=720)
        confirmations.setObjectName("preparationConfirmations")
        confirmations.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        tier_header = confirmations.horizontalHeader()
        tier_header.setTextElideMode(Qt.ElideNone)
        for column, width in enumerate((104, 140, 280, 175, 80, 240, 165)):
            confirmations.setColumnWidth(column,width)
        tier_header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        confirmations.resizeRowsToContents()
        confirmations.setFixedHeight(min(720,43+sum(max(40,confirmations.rowHeight(i)) for i in range(confirmations.rowCount()))))
        for i in range(confirmations.rowCount()): confirmations.setRowHeight(i,max(40,confirmations.rowHeight(i)))
        layout.addWidget(confirmations)
        layout.addWidget(section("本次执行步骤计划", "选择步骤查看完整改动和核实方法。退出维护模式需要单独确认。"))
        steps = self.controller.steps()
        rows = [[row.get("number"), row.get("who"), row.get("action"), row.get("object"), self.brief(row.get("before")) + " → " + self.brief(row.get("after")), row.get("verify"), row.get("checkpoint")] for row in steps]
        planned_steps = table(["序号", "谁来做", "做什么", "改哪个对象", "改前 → 改后", "怎么核实", "确认点"], rows, max_height=580)
        planned_steps.setObjectName("reviewExecutionSteps")
        planned_steps.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        header = planned_steps.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.Interactive)
        for column, width in enumerate((58, 86, 212, 152, 300, 250, 162)):
            planned_steps.setColumnWidth(column, width)
        for index in range(planned_steps.rowCount()):
            planned_steps.setRowHeight(index, 48)
        planned_steps.setFixedHeight(min(580, 33 + 48 * planned_steps.rowCount()))
        layout.addWidget(planned_steps)
        details = text_box("选择步骤行查看完整内容。", 200)
        planned_steps.itemSelectionChanged.connect(lambda: details.setPlainText(self.display(steps[planned_steps.currentRow()])) if 0 <= planned_steps.currentRow() < len(steps) else None)
        layout.addWidget(details)
        start = QPushButton("开始执行（真实环境）" if self.is_live_snapshot() else "开始执行（模拟）")
        start.setObjectName("primaryButton")
        self.start_execution_button = start
        reason = self.execution_start_reason()
        start.setEnabled(not reason)
        start.clicked.connect(self.start_simulation)
        layout.addWidget(start, alignment=Qt.AlignLeft)
        layout.addWidget(label(reason or "将按已确认方案修改新主机，退出维护模式仍需单独确认。" if self.is_live_snapshot() else reason or "仅修改离线快照的内存副本，不连接环境。"))

    def compact(self, value):
        return self.display(value)

    def brief(self, value):
        if isinstance(value, dict) and ("switches" in value or "vmks" in value or "pnics" in value):
            fragments = []
            if "switches" in value:
                fragments.append("交换机：" + "、".join(row.get("name", "未命名") for row in value["switches"]))
            if "uplinks" in value:
                fragments.append("上联：" + "、".join(f"{row.get('slot') or row.get('name')} 对应 {row.get('selected_nic') or row.get('nic') or '待选'}" for row in value["uplinks"]))
            if "vmks" in value:
                vmks = list(value["vmks"].values()) if isinstance(value["vmks"], dict) else value["vmks"]
                fragments.append("vmk：" + "、".join(f"{'+'.join(row.get('roles', []))} {row.get('ip') or '待填IP'}" for row in vmks))
            return "；".join(fragments)
        body = self.display(value)
        lines = body.splitlines()
        return "；".join(lines[:4]) + ("；选择本行查看完整变更" if len(lines) > 4 else "")

    def acceptance_page(self, layout):
        layout.addWidget(label("独立只读验收入口。无需执行扩容也可读取当前集群；选择方案或记录后显示扩容前后对比。"))
        if self.empty(layout):
            button = QPushButton("前往连接 vCenter")
            button.clicked.connect(lambda: self.show_page(0))
            layout.addWidget(button, alignment=Qt.AlignLeft)
            return
        row = QHBoxLayout()
        self.accept_cluster_combo = QComboBox()
        for dc in self.snapshot.get("vc.inventory", {}).get("datacenters", []):
            for cluster in dc.get("clusters", []):
                if cluster.get("vsan_enabled"):
                    self.accept_cluster_combo.addItem(f"{dc.get('name')} → {cluster.get('name')}", cluster.get("id"))
        self.accept_cluster_combo.setCurrentIndex(max(0, self.accept_cluster_combo.findData(self.cluster_id or self.snapshot.get("cluster.identity", {}).get("id"))))
        row.addWidget(self.accept_cluster_combo, 1)
        baseline = QPushButton("选择基线（方案／记录／存档）")
        baseline.clicked.connect(self.select_baseline)
        row.addWidget(baseline)
        current = QPushButton("读取并验收当前集群")
        current.clicked.connect(self.run_acceptance)
        row.addWidget(current)
        layout.addLayout(row)
        layout.addWidget(label("基线：" + ("已选择" if self.acceptance_baseline is not None else "当前方案的首次读取快照")))
        if self.acceptance_data is None:
            self.acceptance_data = self.controller.acceptance(baseline=self.acceptance_baseline)
        data = self.acceptance_data
        layout.addWidget(section("验收结果"))
        summary = data.get("summary", {})
        capacity = summary.get("capacity") or {}
        health = summary.get("health") or {}
        objects = (summary.get("objects") or {}).get("categories") or {}
        resync = summary.get("resync") or {}
        partition = summary.get("partition") or {}
        policies = summary.get("policies") or {}
        status_text = lambda value: "是" if value is True else "否" if value is False else "未能读取"
        overview_rows = [["节点数", f"{summary.get('nodes', '未能读取')} 台"], ["集群裸容量", size(capacity.get("total_bytes"))], ["已用／可用", f"{size(capacity.get('used_bytes'))} / {size(capacity.get('free_bytes'))}"],
                         ["vSAN 缓存健康", f"{health.get('overall', '未能读取')}；生成 {local_time(health.get('generated_at'))}"], ["对象健康", "；".join(f"{k} {n} 个" for k, n in objects.items()) or "未能读取"],
                         ["重同步", f"{resync.get('count', '未能读取')} 个对象；剩余 {size(resync.get('bytes'))}；预计 {resync.get('eta_seconds', '未能读取')} 秒"], ["网络分区", status_text(partition.get("partitioned"))], ["新主机仍在维护模式", status_text(summary.get("new_host_maintenance"))],
                         ["策略合规读取范围", policies.get("scope", "未能读取")]]
        layout.addWidget(table(["验收项目", "实际读取结果"], overview_rows, max_height=430))
        before_after = data.get("before_after", {})
        if before_after:
            layout.addWidget(section("扩容前后对比"))
            nodes = before_after.get("nodes", {})
            raw = before_after.get("raw_capacity_bytes", {})
            layout.addWidget(table(["对比项", "扩容前", "当前"], [["节点数", f"{nodes.get('before', '未能读取')} 台", f"{nodes.get('after', '未能读取')} 台"], ["裸容量", size(raw.get("before")), size(raw.get("after"))], ["基线读取时间", local_time(before_after.get("baseline_at")), local_time(data.get("at"))]]))
        host_rows = data.get("hosts", [])
        if isinstance(host_rows, list):
            layout.addWidget(section("节点、维护状态与磁盘组"))
            layout.addWidget(table(["节点", "vSAN 状态", "维护模式", "磁盘组"], [[row.get("name", row.get("id")), "已启用" if (row.get("vsan") or {}).get("enabled") else "未启用／未能读取", status_text(row.get("maintenance")), f"{len(row.get('disk_groups') or [])} 个" if row.get("disk_groups") is not None else "未能读取"] for row in host_rows]))
        layout.addWidget(section("健康、对象、重同步、网络与策略合规"))
        layout.addWidget(table(["虚拟机／对象", "范围", "缓存策略合规"], [[r.get("vm", r.get("vm_name", "未能读取")), r.get("entity", r.get("scope", "未能读取")), r.get("status", "未能读取")] for r in policies.get("items", [])]))
        details_button = QPushButton("展开完整验收读取详情")
        details_button.setCheckable(True)
        details = text_box(data, 300)
        details.hide()
        details_button.toggled.connect(details.setVisible)
        layout.addWidget(details_button)
        layout.addWidget(details)

    def records_page(self, layout):
        records = self.controller.history()
        layout.addWidget(label(f"本模块独立数据目录：{self.controller.repository.root}。共 {len(records)} 条扩容记录。"))
        if not records:
            layout.addWidget(label("尚无记录。读取、确认、保存或验收后会记录本次操作。"))
            return
        selection = QComboBox()
        for row in records:
            selection.addItem(f"{local_time(row.get('created_at'))}  /  {row.get('id')}", row)
        layout.addWidget(selection)
        timeline = text_box({}, 620)
        def show_record():
            record = selection.currentData()
            lines = []
            for event in record.get("events", []):
                lines.append(f"{local_time(event.get('at'))}  {event.get('event')}\n" + self.display(event.get("data")))
            timeline.setPlainText("\n\n".join(lines))
        selection.currentIndexChanged.connect(show_record)
        show_record()
        layout.addWidget(timeline)
        references = QComboBox()
        references.addItem("选择此记录引用的快照", "")
        def ids(value):
            if isinstance(value, dict):
                result = [value["snapshot_id"]] if isinstance(value.get("snapshot_id"), str) else []
                return result + [item for child in value.values() for item in ids(child)]
            if isinstance(value, list):
                return [item for child in value for item in ids(child)]
            return []
        def fill_references():
            references.clear()
            references.addItem("选择此记录引用的快照", "")
            for snapshot_id in dict.fromkeys(ids(selection.currentData())):
                references.addItem(snapshot_id, snapshot_id)
        selection.currentIndexChanged.connect(fill_references)
        fill_references()
        layout.addWidget(references)
        snapshot_view = text_box("旧格式内嵌快照仍可在记录内容中查看；其他环境快照按编号单独保存。", 200)
        def show_reference():
            if references.currentData():
                try:
                    snapshot_view.setPlainText(self.display(self.controller.repository.load_snapshot(references.currentData()).to_dict()))
                except (ValueError, OSError) as exc:
                    snapshot_view.setPlainText("快照未能读取：" + str(exc))
        references.currentIndexChanged.connect(show_reference)
        layout.addWidget(snapshot_view)
        undo_view = text_box("选择记录查看撤销恢复状态。", 140)
        def show_undo():
            try:
                state = self.controller.repository.load_execution_state(selection.currentData()["id"])
                from ..executor.recovery import restored_journal, undo_step_status, undo_progress
                journal = restored_journal(state)
                rows = state.get("rollback", [])
                progress = undo_progress({**state, "undo_journal":journal}, rows)
                undo_view.setPlainText(progress["label"] + "；" + progress["summary"] + "\n" + ("\n".join(f"第 {row['step']} 步：{undo_step_status(journal,row['step'])}" for row in rows) or "尚无撤销清单；恢复后先读现场。"))
            except (OSError, ValueError, KeyError):
                undo_view.setPlainText("此记录尚无可恢复的执行状态。")
        selection.currentIndexChanged.connect(show_undo)
        show_undo()
        layout.addWidget(undo_view)
        reopen = QPushButton("恢复此执行记录，查看／继续撤销")
        reopen.clicked.connect(lambda: self.open_execution_record(selection.currentData()["id"]))
        layout.addWidget(reopen, alignment=Qt.AlignLeft)

    def open_execution_record(self, record_id):
        if self.execution_running():
            return
        try:
            state = self.controller.repository.load_execution_state(record_id)
            if state.get("mode") != "live" or not self.reader or not self.is_live_snapshot():
                self.footer_status.setText("请先连接同一 vCenter 和新主机，再恢复真实执行记录；已撤销状态可在记录页查看。")
                return
        except (OSError, ValueError) as exc:
            self.read_failed(str(exc))
            return
        def work(worker):
            self.reader.progress = worker.progress.emit
            self.reader.cancelled = worker.cancel_event.is_set
            return self.reader.read(state["plan"]["target"]["id"], state["plan"]["new_host"], self.new_password)
        def complete(snapshot):
            from ..executor.live_backend import LiveBackend
            from ..executor.engine import ExecutionEngine
            from ..readers.live import Credentials
            connection = self.reader.credentials
            credentials = Credentials(connection.server, connection.username, connection.password)
            self.reset_execution_context()
            backend = None
            try:
                backend = LiveBackend(credentials, snapshot, state["plan"], self.controller.repository.allowed_vcenters, new_password=self.new_password, timeouts=self.controller.repository.task_timeouts)
                restored = ExecutionEngine.restore(state, backend=backend, allowed_vcenters=self.controller.repository.allowed_vcenters, event_callback=self.execution_event)
                self.controller.snapshot = snapshot
                self.controller.plan = deepcopy(state["plan"])
                self.controller.record_id = record_id
                self.controller.baseline = Snapshot.from_dict(state["baseline"])
                self.engine, self.real_execution = restored, True
                self.show_page(8, force=True)
            except Exception as exc:
                if backend:
                    backend.close()
                self.read_failed(str(exc))
        self.start_worker(work, complete)

    def host_comparison(self, layout):
        layout.addWidget(section("新主机与现有节点对比", "差异用黄色标出；驱动、固件缺失显示“未能读取”。"))
        ids = hosts(self.snapshot)
        columns = [("新主机", "new")] + [(self.snapshot.get(f"host.{h}.identity", {}).get("name", h), f"host.{h}") for h in ids]
        rows = []
        for field, title in (("version", "版本"), ("build", "Build"), ("model", "硬件型号"), ("cpu_model", "CPU 型号"), ("cpu_packages", "CPU 个数"), ("cpu_cores", "CPU 核数"), ("memory_bytes", "内存")):
            values = [self.snapshot.get(prefix + ".identity", {}).get(field) for _, prefix in columns]
            rows.append([title, *(size(v) if field == "memory_bytes" else f"{v} 个" if field == "cpu_packages" and v is not None else f"{v} 核" if field == "cpu_cores" and v is not None else v for v in values)])
        for kind, title in (("nics", "网卡：型号／驱动／固件"), ("hbas", "HBA：型号／驱动／固件")):
            rows.append([title, *("\n".join(f"{d.get('device', '')}  {d.get('model') or '未能读取'} / {d.get('driver') or '未能读取'} / {d.get('firmware') or '未能读取'}" for d in self.snapshot.get(prefix + ".drivers", {}).get(kind, [])) or "未能读取" for _, prefix in columns)])
        rows.append(["可用磁盘", *("、".join(f"{size(d.get('size_bytes'))}" for d in self.snapshot.get(prefix + ".disks", []) if d.get("eligible")) or "无／未能读取" for _, prefix in columns)])
        compare = table(["项目", *(name for name, _ in columns)], rows, max_height=560)
        for row in range(compare.rowCount()):
            peer_values = {compare.item(row, col).text() for col in range(2, compare.columnCount())}
            for col in range(1, compare.columnCount()):
                if compare.item(row, col).text() not in peer_values or len(peer_values) > 1:
                    compare.item(row, col).setData(TONE_ROLE, "warning")
        layout.addWidget(compare)

    def base_page(self, layout):
        if self.empty(layout):
            return
        layout.addWidget(label(f"放置位置：{self.plan.get('target', {}).get('datacenter', '未能读取')}。执行时先挂在数据中心下并进入维护模式，最终检查通过后才移入集群。"))
        self.address_planning_table(layout)
        layout.addWidget(section("ESXi 许可"))
        licenses = self.snapshot.get("vc.licenses", [])
        layout.addWidget(table(["名称", "版本／版次", "计量单位", "总量", "已用", "剩余", "到期日", "现有节点在用"], [[l.get("name"), f"{l.get('version') or '未能读取'} / {l.get('edition') or l.get('edition_key') or '未能读取'}", l.get("unit"), l.get("total"), l.get("used"), l.get("remaining"), l.get("expires_at") or ("永久" if l.get("expiry_known") else "未能读取"), "、".join(l.get("in_use_by", [])) or "无"] for l in licenses if l.get("product") == "esxi"]))
        license_combo = QComboBox()
        license_combo.addItem("请选择 ESXi 许可", "")
        for row in licenses:
            if row.get("product") == "esxi":
                license_combo.addItem(f"{row.get('name')} / 剩余 {row.get('remaining', '未能读取')} {row.get('unit', '')}", row["id"])
        license_combo.setCurrentIndex(max(0, license_combo.findData(self.plan.get("license_id", ""))))
        license_combo.currentIndexChanged.connect(lambda: self.set_plan("license_id", license_combo.currentData(), 3))
        layout.addWidget(license_combo)
        layout.addWidget(section("vSAN 许可"))
        vsan = next((f for f in self.controller.findings if f.code == "C-13"), None)
        if vsan:
            layout.addWidget(label(vsan.current))
        self.cards(layout, self.page_findings())

    def address_planning_table(self,layout):
        layout.addWidget(section("地址规划","客户填写新主机独有的主机名、域名和服务 IP；其余参数从现有节点带出核对。管理 IP 请先在主机控制台配好，软件用它连接。"))
        rows = self.controller.address_plan()
        widget = QTableWidget(len(rows),4)
        widget.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        widget.setAccessibleName("地址规划表")
        widget.setHorizontalHeaderLabels(["配置项","规划值","来源","核对与说明"])
        widget.verticalHeader().setVisible(False)
        widget.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        widget.horizontalHeader().setStretchLastSection(True)
        for column,width in enumerate((185,240,265)): widget.setColumnWidth(column,width)
        self.base_source_labels = {}
        for index,row in enumerate(rows):
            widget.setItem(index,0,QTableWidgetItem(row["label"]))
            widget.setItem(index,3,QTableWidgetItem(row.get("detail") or ("新主机独有，请按客户规划填写" if row["source_kind"] == "customer" else "修改带出参数后，请重新核对相关确认项")))
            value = row["value"]
            if row["id"].endswith((".mtu",".vlan")) and row["editable"]:
                editor = QSpinBox()
                editor.setRange(576 if row["id"].endswith(".mtu") else 0,9000 if row["id"].endswith(".mtu") else 4095)
                editor.setValue(int(value or (1500 if row["id"].endswith(".mtu") else 0)))
                editor.valueChanged.connect(lambda value,key=row["id"]:self.edit_address_field(key,value))
            else:
                editor = QLineEdit(", ".join(value) if isinstance(value,list) else str(value or ""))
                editor.setReadOnly(not row["editable"])
                editor.editingFinished.connect(lambda key=row["id"],e=editor:self.edit_address_field(key,e.text().strip()))
            editor.setAccessibleName(row["label"])
            self.address_fields[row["id"]] = editor
            widget.setCellWidget(index,1,editor)
            source = label(row["source"])
            self.address_sources[row["id"]] = source
            if row["id"].startswith("base."): self.base_source_labels[row["id"][5:]] = source
            widget.setCellWidget(index,2,source)
            widget.setRowHeight(index,88 if not row["editable"] else 52)
        widget.setFixedHeight(40+sum(widget.rowHeight(i) for i in range(widget.rowCount())))
        layout.addWidget(widget)
        self.sync_address_fields()

    def sync_address_fields(self):
        for row in self.controller.address_plan():
            editor = getattr(self,"address_fields",{}).get(row["id"])
            if editor:
                editor.blockSignals(True)
                if isinstance(editor,QSpinBox): editor.setValue(int(row["value"] or (1500 if row["id"].endswith(".mtu") else 0)))
                else: editor.setText(", ".join(row["value"]) if isinstance(row["value"],list) else str(row["value"] or ""))
                editor.blockSignals(False)
                set_appearance(editor, "opsModified", row["source_kind"] == "modified")
                self.address_sources[row["id"]].setText(row["source"])
                set_appearance(self.address_sources[row["id"]], "opsTone", "warning" if row["source_kind"] == "modified" else "")

    def edit_address_field(self,key,value):
        if key.startswith("base."):
            field = key[5:]
            self.edit_base(field,str(value),field in ("dns_servers","search_domains","ntp_servers"))
        elif key.startswith("vmk."):
            _,role,field = key.split(".")
            self.edit_vmk(role,field,value)
        self.sync_address_fields()

    def _load_scene(self, name):
        if self.execution_running():
            return
        snapshot = load_scene(name)
        self.controller.load(snapshot, example_plan(snapshot))
        self.reader = None
        self.engine = None
        self.real_execution = False
        self.final_confirmed.clear()
        self.vc_password = self.new_password = ""
        self.vc_address = snapshot.origin.get("vcenter", "")
        self.vc_username = snapshot.origin.get("username", "")
        self.new_address = snapshot.origin.get("new_host", "")
        self.cluster_id = snapshot.get("cluster.identity", {}).get("id", "")
        self.saved_label = "离线演练方案，尚未保存"
        self.acceptance_data = None
        self.dirty_after = None
        self.review_needed.clear()
        self.discovery_snapshot = None
        self.visited = {0}
        self.page_index = 0
        self.render()

    def start_worker(self, callback, complete):
        if self._closing:
            return
        if self.worker is not None:
            self.footer_status.setText("已有读取任务正在进行，请等待或取消。")
            return
        worker = ReadWorker(callback, (self.vc_password, self.new_password))
        self.worker = worker
        worker.progress.connect(lambda title, done, total: self.footer_status.setText(f"{title}  {done}/{total} 台主机" if total else title))
        worker.completed.connect(lambda result: self.receive_read_result(result, complete))
        worker.failed.connect(self.read_failed)
        worker.finished.connect(lambda: self.worker_finished(worker))
        self.cancel.show()
        self.footer_status.setText("正在读取…")
        worker.start()
        self.update_footer()

    def receive_read_result(self, result, complete):
        if self._closing:
            return
        try:
            complete(result)
        except Exception as exc:
            self.read_failed(str(clean(str(exc), (self.vc_password, self.new_password))))

    def worker_finished(self, worker):
        if self.worker is worker:
            self.worker = None
            self.update_footer()
            if self.page_index == 0:
                self.execution_targets.refresh()
        worker.deleteLater()

    def read_failed(self, message):
        if self._closing:
            return
        self.last_error = message
        if message.startswith("读取失败："):
            self.controller.stop_on_read_failure(message)
            if self.snapshot:
                self.render()
            self.footer_status.setText(message)
        else:
            self.footer_status.setText("读取失败：" + message)
        QMessageBox.warning(self, "读取未完成", message)

    def cancel_read(self):
        if self.worker:
            self.worker.cancel_event.set()
            self.footer_status.setText("已请求取消，等待当前只读请求返回。")

    def discover(self):
        if self.execution_running() or self.worker is not None:
            return
        self.vc_address = self.address_edit.text().strip()
        self.vc_username = self.user_edit.text().strip()
        self.vc_password = self.password_edit.text()
        if not self.vc_address or not self.vc_username or not self.vc_password:
            self.footer_status.setText("请填写 vCenter 地址、账号和密码。")
            return
        self._observed_vcenter = None
        self.reader = None
        self.execution_targets.set_target()
        def work(worker):
            from ..readers.live import Credentials, LiveReader
            reader = LiveReader(Credentials(self.vc_address, self.vc_username, self.vc_password), progress=worker.progress.emit, cancelled=worker.cancel_event.is_set, timeout=self.controller.repository.read_timeout)
            return reader, reader.discover()
        def complete(result):
            reader, snapshot = result
            require_read(snapshot)
            self.reader = reader
            self._remember_vcenter(snapshot)
            if self.controller.needs_refresh and self.snapshot:
                self.discovery_snapshot = snapshot
            else:
                self.controller.load(snapshot)
                self.reset_execution_context()
            self.last_error = ""
            self.saved_label = "尚未保存"
            self.render()
        self.start_worker(work, complete)

    def _remember_vcenter(self, snapshot):
        about = snapshot.get("vc.about", {})
        self._observed_vcenter = (
            snapshot.origin.get("vcenter") or about.get("address"),
            about.get("instance_uuid"),
        ) if snapshot.origin.get("mode") == "live" and snapshot.known("vc.about") else None

    def read_selected_cluster(self):
        self.cluster_id = self.cluster_combo.currentData() if hasattr(self, "cluster_combo") else self.cluster_id
        if not self.cluster_id:
            self.footer_status.setText("请选择开启 vSAN 的集群。")
            return
        self.reread()

    def read_new_host(self):
        self.new_address = self.new_address_edit.text().strip()
        self.new_password = self.new_password_edit.text()
        if self.snapshot and self.snapshot.origin.get("mode") in ("offline", "archive"):
            self.reread()
            return
        if not self.new_address or not self.new_password:
            self.footer_status.setText("请填写新主机的管理地址和 root 密码。")
            return
        self.reread()

    def reread(self, item_code=None, after=None):
        if self.execution_running():
            return
        if isinstance(item_code, bool):
            item_code = None
        if not self.snapshot:
            return
        mode = self.snapshot.origin.get("mode")
        if mode == "offline":
            snapshot = load_scene(self.snapshot.origin["scenario"])
            try:
                self.controller.recheck(snapshot, item_code)
            except ReadFailure as exc:
                self.read_failed(str(exc))
                return
            self.saved_label = "已重新读取离线演练场景"
            if after:
                after()
            self.render()
            return
        if mode == "archive" and self.reader is None:
            path = self.snapshot.origin.get("archive_path") or self.snapshot.origin.get("archive")
            document = read_json(path) if path else self.snapshot.to_dict()
            snapshot = Snapshot.from_dict(document.get("snapshot", document))
            snapshot.origin.update(mode="archive", archive_file=self.snapshot.origin.get("archive_file") or Path(path).name if path else "JSON 存档", archive_path=path or "")
            try:
                self.controller.recheck(snapshot, item_code)
            except ReadFailure as exc:
                self.read_failed(str(exc))
                return
            self.saved_label = "存档已重放；现场状态仍以存档读取时间为准"
            if after:
                after()
            self.render()
            return
        if not self.reader:
            self.footer_status.setText("重新打开的真实环境方案需要先在连接页重新连接 vCenter。")
            return
        cluster = self.cluster_id or self.snapshot.get("cluster.identity", {}).get("id", "")
        if not cluster:
            self.footer_status.setText("请选择目标集群。")
            return
        def work(worker):
            self.reader.progress = worker.progress.emit
            self.reader.cancelled = worker.cancel_event.is_set
            snapshot = self.reader.read(cluster, self.new_address, self.new_password)
            require_read(snapshot)
            if hasattr(self.reader,"resolve_planned_dns") and snapshot.get("new.connection",{}).get("connected"):
                plan = self.plan if self.plan.get("target",{}).get("id") == snapshot.get("cluster.identity",{}).get("id") and self.plan.get("new_host") == snapshot.origin.get("new_host") else build_plan(snapshot)
                self.reader.resolve_planned_dns(snapshot,plan)
            return snapshot
        def complete(snapshot):
            require_read(snapshot)
            self._remember_vcenter(snapshot)
            first_full = not self.snapshot.get("cluster.identity") or not self.plan.get("network", {}).get("uplinks") or not self.snapshot.get("new.identity") and snapshot.get("new.identity")
            changed_target = bool(self.plan.get("target", {}).get("id") and self.plan["target"]["id"] != snapshot.get("cluster.identity", {}).get("id"))
            changed_vcenter = self.snapshot.get("vc.about", {}).get("instance_uuid") != snapshot.get("vc.about", {}).get("instance_uuid")
            old_uuid = self.snapshot.get("new.identity", {}).get("uuid")
            new_uuid = snapshot.get("new.identity", {}).get("uuid")
            changed_new_host = bool(old_uuid and new_uuid and old_uuid != new_uuid)
            if changed_target or changed_vcenter or changed_new_host or first_full and not self.controller.needs_refresh:
                self.controller.load(snapshot)
                self.reset_execution_context()
            else:
                self.controller.recheck(snapshot, item_code)
            self.saved_label = "读取完成，尚未保存"
            self.last_error = ""
            self.acceptance_data = None
            if after:
                after()
            self.render()
        self.start_worker(work, complete)

    def probe_ip(self, role):
        vmk = self.plan.get("network", {}).get("vmks", {}).get(role, {})
        ip = vmk.get("ip", "")
        services = vmk.get("roles") or [role]
        service = "vsan" if "vsan" in services else "vmotion"
        if not self.reader or not ip or self.snapshot.origin.get("mode") != "live":
            return
        def work(worker):
            self.reader.progress = worker.progress.emit
            self.reader.cancelled = worker.cancel_event.is_set
            return self.reader.probe(self.snapshot, service, ip)
        def complete(result):
            self.plan.setdefault("probe_results", {})[role] = {**result, "ip": ip}
            self.changed(4)
            self.render()
        self.start_worker(work, complete)

    def check_planned_dns(self):
        if not self.reader or not self.is_live_snapshot() or not hasattr(self.reader,"resolve_planned_dns"): return
        snapshot,plan = Snapshot.from_dict(self.snapshot.to_dict()),deepcopy(self.plan)
        def work(worker): return self.reader.resolve_planned_dns(snapshot,plan)
        def complete(snapshot):
            self.controller.recheck(snapshot)
            self.render()
        self.start_worker(work,complete)

    def verify_manual(self, key, confirmation_party="工程师", operator=None, note=""):
        step = next((s for s in self.controller.manuals() if s["id"] == key), None)
        if step is None:
            return
        dns = self._linked_dns_finding() if key == "dns_records" else None
        def verify():
            try:
                self.controller.verify_manual(key,confirmation_party,operator,note)
                current = self._linked_dns_finding() if dns else None
                if current and current.fingerprint == dns.fingerprint and not self.controller.is_confirmed(current):
                    self.controller.confirm(current.code, True, note)
            except (ValueError, OSError) as exc:
                self.footer_status.setText(str(exc))
                return False
            return True
        if step.get("verification", "").startswith("manual:") or step.get("verification") == "address_probe":
            if verify(): self.render()
        else:
            self.reread(after=verify)

    def open_archive(self):
        if self.execution_running():
            return
        path, _ = QFileDialog.getOpenFileName(self, "打开只读存档", str(self.controller.repository.root), "JSON 存档 (*.json)")
        if not path:
            return
        try:
            snapshot = Snapshot.from_dict(read_json(path))
            snapshot.origin.update(mode="archive", archive_file=Path(path).name, archive_path=path)
            self.controller.load(snapshot)
            self.reset_execution_context()
            self.discovery_snapshot = None
            self.reader = None
            self.discovery_snapshot = None
            self.vc_password = self.new_password = ""
            self.saved_label = "存档回放，尚未保存方案"
            self.page_index = 0
            self.acceptance_data = None
            self.render()
        except Exception as exc:
            self.read_failed(str(exc))

    def save_archive(self):
        if not self.snapshot:
            self.footer_status.setText("请先读取环境。")
            return
        path, _ = QFileDialog.getSaveFileName(self, "保存本次只读存档", str(self.controller.repository.root / "archives" / "环境存档.json"), "JSON 存档 (*.json)")
        if path:
            self.controller.repository.save_archive(self.snapshot, Path(path))
            self.footer_status.setText("已保存不含密码的只读存档。")

    def save_plan(self):
        if not self.snapshot:
            self.footer_status.setText("请先读取环境并规划。")
            return
        try:
            path = self.controller.save()
            self.saved_label = f"方案已保存：{Path(path).name}"
            self.update_context()
            self.footer_status.setText(str(path))
        except Exception as exc:
            self.read_failed(str(exc))

    def open_plan(self):
        if self.execution_running():
            return
        path, _ = QFileDialog.getOpenFileName(self, "打开规划方案", str(self.controller.repository.root / "plans"), "JSON 方案 (*.json)")
        if not path:
            return
        try:
            self.controller.open_plan(path)
            self.reset_execution_context()
            document = read_json(path)
            self.saved_label = f"保存时间 {local_time(document.get('saved_at'))}；需要重新读取"
            self.vc_address = self.snapshot.origin.get("vcenter", "")
            self.vc_username = self.snapshot.origin.get("username", "")
            self.new_address = self.snapshot.origin.get("new_host", "")
            self.vc_password = self.new_password = ""
            self.reader = None
            self.acceptance_data = None
            self.page_index = 0
            self.render()
        except Exception as exc:
            self.read_failed(str(exc))

    def change_operator(self):
        name, accepted = QInputDialog.getText(self, "确认人显示名", "用于本模块的确认记录", text=self.controller.repository.operator)
        if accepted:
            self.controller.repository.save_operator(name)
            self.footer_status.setText(f"确认人：{self.controller.repository.operator}")

    def read_settings(self):
        if self.operation_active():
            self.footer_status.setText("请等待当前操作完成或暂停后修改设置。")
            return
        self.settings_dialog().exec()

    def settings_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("vSAN 扩容模块设置")
        dialog.resize(920, 780)
        layout = QVBoxLayout(dialog)
        grid = self._standalone_insurance_settings(layout) if not self.embedded else None
        layout.addWidget(section("读取与任务超时", "单位均为秒。任务超时后先读回核实，不自动重连后继续写。"))
        form = QFormLayout()
        read = QSpinBox()
        read.setRange(5, 300)
        read.setValue(self.controller.repository.read_timeout)
        form.addRow("新主机读取", read)
        task_fields = {}
        labels = {"add_host": "加入 vCenter", "maintenance": "进入／退出维护模式", "dvs": "加入 vDS", "move_host": "移入集群", "disk_group": "创建磁盘组", "other": "其他任务", "readback": "读回核实累计等待"}
        for key, value in self.controller.repository.task_timeouts.items():
            field = QSpinBox()
            field.setRange(1, 86400)
            field.setValue(value)
            task_fields[key] = field
            form.addRow(labels[key], field)
        layout.addLayout(form)
        error = label("")
        layout.addWidget(error)
        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Save).setText("保存设置")
        buttons.button(QDialogButtonBox.Cancel).setText("取消")
        def save():
            try:
                if grid is not None:
                    values = []
                    for index in range(grid.rowCount()):
                        address = grid.item(index, 0).text().strip() if grid.item(index, 0) else ""
                        uuid = grid.item(index, 1).text().strip() if grid.item(index, 1) else ""
                        if address or uuid:
                            values.append({"address": address, "instance_uuid": uuid})
                    self.controller.repository.save_allowed_vcenters(values)
                self.controller.repository.save_task_timeouts({key: field.value() for key, field in task_fields.items()})
                self.controller.repository.save_read_timeout(read.value())
                if self.reader:
                    self.reader.timeout = read.value()
                if self.engine and self.real_execution:
                    self.engine.allowed_vcenters = self.controller.repository.allowed_vcenters
                    self.engine.environment.registry = self.controller.repository.allowed_vcenters
                dialog.accept()
                self.render()
            except (ValueError, TypeError) as exc:
                error.setText("设置未保存：" + str(exc))
        buttons.accepted.connect(save)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)
        dialog.insurance_table = grid
        dialog.task_fields = task_fields
        return dialog

    def _standalone_insurance_settings(self, layout):
        layout.addWidget(section("允许真实执行的 vCenter", "地址和 instanceUuid 必须同时匹配。"))
        entries = self.controller.repository.allowed_vcenters
        grid = QTableWidget(len(entries), 2)
        grid.setHorizontalHeaderLabels(["vCenter 地址", "instanceUuid"])
        grid.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        grid.setMinimumHeight(160)
        for row, entry in enumerate(entries):
            grid.setItem(row, 0, QTableWidgetItem(entry["address"]))
            grid.setItem(row, 1, QTableWidgetItem(entry["instance_uuid"]))
        layout.addWidget(grid)
        row = QHBoxLayout()
        add = QPushButton("添加空行")
        add.clicked.connect(lambda: grid.insertRow(grid.rowCount()))
        delete = QPushButton("移除选中行")
        delete.clicked.connect(lambda: grid.removeRow(grid.currentRow()) if grid.currentRow() >= 0 else None)
        current = QPushButton("填入当前真实连接（保存后生效）")
        current.setEnabled(self.is_live_snapshot() and bool(self.snapshot.get("vc.about", {}).get("instance_uuid")))
        def add_current():
            index = grid.rowCount()
            grid.insertRow(index)
            grid.setItem(index, 0, QTableWidgetItem(self.snapshot.origin.get("vcenter", "")))
            grid.setItem(index, 1, QTableWidgetItem(self.snapshot.get("vc.about", {}).get("instance_uuid", "")))
        current.clicked.connect(add_current)
        for button in (add, delete, current):
            row.addWidget(button)
        layout.addLayout(row)
        return grid

    def reconnect_new_host(self):
        if self.execution_running():
            return
        self.new_address = self.new_address_edit.text().strip()
        self.new_password = self.new_password_edit.text()
        if not self.reader:
            self.footer_status.setText("只重读新主机需要已连接真实 vCenter；离线数据请使用重新读取。")
            return
        if not self.new_address or not self.new_password:
            self.footer_status.setText("请填写新主机管理地址及 root 密码。")
            return
        def work(worker):
            self.reader.progress = worker.progress.emit
            self.reader.cancelled = worker.cancel_event.is_set
            return self.reader.read_new_host(self.snapshot, self.new_address, self.new_password, timeout=self.controller.repository.read_timeout)
        def complete(snapshot):
            require_read(snapshot, focused=True, previous=self.snapshot)
            old_uuid = self.snapshot.get("new.identity", {}).get("uuid")
            new_uuid = snapshot.get("new.identity", {}).get("uuid")
            if old_uuid and new_uuid and old_uuid != new_uuid:
                self.controller.load(snapshot)
                self.reset_execution_context()
            else:
                self.controller.recheck(snapshot, "H-01")
            self.saved_label = "新主机已重新连接；现有集群未重读"
            self.render()
        self.start_worker(work, complete)

    def select_baseline(self):
        path, _ = QFileDialog.getOpenFileName(self, "选择扩容前基线", str(self.controller.repository.root), "JSON 方案、记录或存档 (*.json)")
        if not path:
            return
        try:
            document = read_json(path)
            if "events" in document:
                snapshots = [e.get("data", {}).get("snapshot") for e in document["events"] if e.get("data", {}).get("snapshot")]
                if not snapshots:
                    raise ValueError("此记录没有可用的环境读取基线")
                document = self.controller.repository.snapshot_value(snapshots[0]).to_dict()
            result = self.controller.acceptance(baseline=document)
            self.acceptance_baseline = document
            self.acceptance_data = result
            self.render()
        except Exception as exc:
            self.read_failed(str(exc))

    def run_acceptance(self):
        cluster = self.accept_cluster_combo.currentData()
        if self.snapshot.origin.get("mode") in ("offline", "archive"):
            self.acceptance_data = self.controller.acceptance(baseline=self.acceptance_baseline)
            self.render()
            return
        if not self.reader:
            self.footer_status.setText("请先连接 vCenter。")
            return
        def work(worker):
            self.reader.progress = worker.progress.emit
            self.reader.cancelled = worker.cancel_event.is_set
            return self.reader.read(cluster, self.new_address, self.new_password)
        def complete(snapshot):
            self.acceptance_data = self.controller.acceptance(snapshot=snapshot, baseline=self.acceptance_baseline)
            self.render()
        self.start_worker(work, complete)

    def closeEvent(self, event):
        if self.simulation_worker and self.simulation_worker.isRunning():
            self.engine.pause_after_current()
            self.footer_status.setText("已请求在当前步骤完成后暂停，请暂停后关闭窗口。" if self.real_execution else "已请求在当前模拟步骤完成后暂停，请暂停后关闭窗口。")
            event.ignore()
            return
        if self.worker and self.worker.isRunning():
            self.worker.cancel_event.set()
            self.footer_status.setText("正在取消只读请求，请等待请求返回后关闭窗口。")
            event.ignore()
            return
        self.release_session()
        event.accept()

    def active_workers(self):
        return [worker for worker in (self.worker, self.simulation_worker) if worker is not None]

    def operation_active(self):
        return self.simulation_worker is not None

    def _operation_block_reason(self):
        if self._closing:
            return "软件正在退出。"
        return self._operation_guard() if self._operation_guard else ""

    def refresh_operation_controls(self):
        if self.page_index == 7 and self.start_execution_button is not None:
            reason = self.execution_start_reason()
            self.start_execution_button.setEnabled(not reason)
            self.start_execution_button.setToolTip(reason)
        if self.page_index == 0:
            self.execution_targets.refresh()

    def begin_shutdown(self):
        self._closing = True
        if self.simulation_worker is not None and self.engine:
            self.pause_simulation()
        if self.worker is not None:
            self.cancel_read()

    def release_session(self):
        for field in self.findChildren(QLineEdit):
            if field.echoMode() == QLineEdit.EchoMode.Password:
                field.clear()
        self.vc_password = self.new_password = ""
        self.reader = None
        self._observed_vcenter = None
        self.reset_execution_context()

    @staticmethod
    def simulation_status(state):
        return {"ready": "未开始", "running": "进行中", "paused": "已暂停", "waiting_manual": "等待人工",
                "waiting_confirmation": "等待确认", "waiting_exit": "等待退出维护模式", "failed": "失败", "completed": "完成",
                "rolled_back": "已撤销", "blocked": "有阻断", "pending": "未开始", "done": "完成", "skipped": "跳过",
                "complete": "完成"}.get(state, state)

    def execution_start_reason(self):
        reason = self._operation_block_reason()
        if reason:
            return reason
        if self.controller.read_failure:
            return self.controller.read_failure
        if not self.snapshot:
            return "请先读取环境或载入存档"
        if self.is_live_snapshot():
            reason = self.insurance_reason()
            if reason:
                return reason
            if not self.reader:
                return "请先重新连接 vCenter，凭据只保留在内存中"
            if not self.new_password:
                return "请在新主机页填写 root 密码并核实连接"
        if self.engine is not None:
            return "已有执行记录，请到执行页继续处理；重新载入环境可开始新方案"
        if self.controller.needs_refresh:
            return "方案需重新读取并检查后才能执行" if self.is_live_snapshot() else "方案需重新读取并检查后才能执行模拟"
        pending = self.controller.pending()
        waiting = self.controller.missing_preparation()
        if pending or waiting:
            reasons = []
            if pending: reasons.append("检查待处理："+"、".join(f"{f.code} {f.title}" for f in pending))
            if waiting: reasons.append(f"还有 {len(waiting)} 项必须确认："+"、".join(step["action"] for step in waiting))
            return "；".join(reasons)
        if self.operation_active():
            return "真实执行正在进行" if self.is_live_snapshot() else "模拟执行正在进行"
        return ""

    def is_live_snapshot(self):
        return bool(self.snapshot and self.snapshot.origin.get("mode") == "live")

    def insurance_reason(self):
        if not self.is_live_snapshot():
            return ""
        from ..executor.insurance import allowed
        return "" if allowed(self.snapshot, self.controller.repository.allowed_vcenters) else "该 vCenter 不在允许真实执行的清单里。请在连接页核对地址和 instanceUuid 后登记。"

    def confirmation_dialog(self, kind):
        with display_scope(getattr(self, "_display_names", display_names(self.snapshot))):
            return self._confirmation_dialog(kind)

    def _confirmation_dialog(self, kind):
        dialog = QDialog(self)
        dialog.setWindowTitle({"start": "确认开始模拟执行", "reconfirm": "重新核对并确认当前方案", "exit": "退出维护模式确认", "rollback": "撤销确认"}[kind])
        dialog.resize(1060, 700)
        content = QVBoxLayout(dialog)
        real = self.real_execution or self.is_live_snapshot()
        content.addWidget(pill("真实环境执行 · 请核对目标" if real else "模拟执行，不连接环境", "block" if real else "confirm"))
        about = self.snapshot.get("vc.about", {})
        identity = self.snapshot.get("new.identity", {})
        evidence = self.plan.get("certificate_evidence", {})
        ownership = self.snapshot.get("new.ownership", {})
        content.addWidget(table(["确认目标", "实际值"], [["vCenter 名称", about.get("name") or self.snapshot.origin.get("vcenter_name") or "未单独读取，以连接地址和 instanceUuid 核实"], ["vCenter 地址", self.snapshot.origin.get("vcenter") or about.get("address")], ["vCenter instanceUuid", about.get("instance_uuid")], ["目标集群", self.plan.get("target", {}).get("name")], ["新主机 IP／名称", f"{self.plan.get('new_host')} / {identity.get('name') or self.plan.get('base', {}).get('hostname') or '未能读取'}"], ["新主机证书 SHA-1", self.plan.get("certificate_thumbprint") or ("已在本 vCenter，跳过登记" if ownership.get("owner") == "this" else "待只读读取并确认" if real else "模拟环境，不读取证书")], ["证书 SHA-256", evidence.get("sha256") or "不适用／未读取"]], max_height=250))
        if real:
            dialog.setWindowTitle(dialog.windowTitle().replace("模拟", ""))
        if kind in ("start", "reconfirm"):
            content.addWidget(label("确认点①：核对本次实际将执行的步骤。方案或现状变化后，步骤引擎会停下要求重新确认。" if kind == "start" else "方案或现状已经变化。请重新核对当前方案和剩余步骤；确认后仍会重跑检查，有阻断就停止。", title=True))
            planned_steps = self.controller.steps()
            if kind == "reconfirm" and self.engine:
                from ..planning import future_steps
                self.review_changes(content, self.engine.state_changes())
                planned_steps = [step for step in future_steps(self.engine.snapshot, self.plan, self.controller.manuals()) if step.get("number", 0) >= self.engine.current_step]
            planned = table(["序号", "谁来做", "步骤", "改哪个对象", "改前 → 改后"], [[step.get("number"), step.get("who"), step.get("action"), step.get("object"), self.brief(step.get("before")) + " → " + self.brief(step.get("after"))] for step in planned_steps], max_height=330)
            content.addWidget(planned)
            step_detail = text_box("选择步骤行查看完整变更和读回办法。", 130)
            planned.itemSelectionChanged.connect(lambda: step_detail.setPlainText(self.display(planned_steps[planned.currentRow()])) if 0 <= planned.currentRow() < len(planned_steps) else None)
            content.addWidget(step_detail)
        elif kind == "exit":
            content.addWidget(label("确认点②：单独退出新主机维护模式", title=True))
            content.addWidget(label("建议在业务低峰期做。退出后 DRS 可能往新主机迁移虚拟机，vSAN 可能开始数据再平衡。" + ("当前操作会修改真实新主机。" if real else "当前仅模拟这些状态变化。")))
            content.addWidget(text_box({"新主机": self.plan.get("new_host"), "目标集群": self.plan.get("target", {}).get("name"), "改前": "维护模式", "改后": "退出维护模式并自动完成扩容后验收"}, 200))
        else:
            content.addWidget(label("核对已完成步骤的反向撤销清单", title=True))
            rows = self.engine.rollback_plan() if self.engine else []
            changes = [{"step": row.get("step", row.get("number")), "status": row.get("undo_status", "待撤销"), "action": row.get("action"), "object": row.get("object"), "changes": self.snapshot_changes(row.get("before"), row.get("after"))} for row in rows]
            content.addWidget(table(["序号", "状态", "撤销做什么", "对象", "改后 → 改回"], [[row.get("step"), row["status"], row.get("action"), self.compact(row.get("object")), "\n".join(f"{change['path']}：{self.change_summary(change['before'])} → {self.change_summary(change['after'])}" for change in row["changes"][:5])] for row in changes], max_height=320))
            content.addWidget(text_box(changes, 180))
            if self.engine and self.engine.current_step >= 11:
                content.addWidget(pill("主机已进入 vSAN 集群。撤销前须评估数据迁移和安全移出；本批只生成清单，不提供一键执行。", "block"))
            else:
                content.addWidget(label("只撤销本次实际完成的变更；跳过、沿用的配置不撤销。撤销前会先读回核实，现状被人改动则停止。" if real else "仅撤销模拟环境中已完成的步骤。"))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText({"start": "确认开始模拟", "reconfirm": "确认当前方案", "exit": "确认模拟退出", "rollback": "确认模拟撤销"}[kind])
        buttons.button(QDialogButtonBox.Cancel).setText("取消")
        if real:
            buttons.button(QDialogButtonBox.Ok).setText(buttons.button(QDialogButtonBox.Ok).text().replace("模拟", ""))
            if self.insurance_reason():
                buttons.button(QDialogButtonBox.Ok).setEnabled(False)
                content.addWidget(pill(self.insurance_reason(), "block"))
        if kind == "rollback" and self.engine and self.engine.current_step >= 11:
            buttons.button(QDialogButtonBox.Ok).setEnabled(False)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        content.addStretch()
        content.addWidget(buttons)
        return dialog

    def start_simulation(self):
        reason = self.execution_start_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        if self.is_live_snapshot() and self.snapshot.get("new.ownership", {}).get("owner") != "this":
            def work(worker):
                from ..readers.certificates import read_certificate_fingerprint
                return read_certificate_fingerprint(self.plan.get("new_host", ""), self.controller.repository.read_timeout)
            def complete(evidence):
                if not evidence.get("sha1"):
                    raise ValueError("未能取得新主机证书 SHA-1 指纹，不能登记主机")
                self.plan["certificate_thumbprint"] = evidence["sha1"]
                self.plan["certificate_evidence"] = evidence
                self.changed(7)
                self.begin_execution_confirmation()
            self.start_worker(work, complete)
            return
        self.begin_execution_confirmation()

    def begin_execution_confirmation(self):
        reason = self.execution_start_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        dialog = self.confirmation_dialog("start")
        if dialog.exec() != QDialog.Accepted:
            return
        reason = self.execution_start_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        from ..executor.engine import SimulationEngine
        self.real_execution = self.is_live_snapshot()
        backend = None
        snapshot = self.snapshot
        if self.real_execution:
            if self.snapshot.get("new.ownership", {}).get("owner") != "this" and not self.plan.get("certificate_thumbprint"):
                self.footer_status.setText("新主机证书指纹未确认，不能开始执行")
                return
            from ..executor.live_backend import LiveBackend
            backend = LiveBackend(self.reader.credentials, self.snapshot, self.plan,
                registry=self.controller.repository.allowed_vcenters, timeouts=self.controller.repository.task_timeouts, new_password=self.new_password)
        elif self.snapshot.origin.get("mode") == "archive":
            snapshot = Snapshot.from_dict(self.snapshot.to_dict())
            snapshot.origin.update(mode="simulation", simulation=True, archive_label=self.snapshot.origin.get("archive_file") or self.snapshot.origin.get("archive") or "存档")
        self.engine = SimulationEngine(snapshot, self.plan, operator=self.controller.repository.operator,
            confirmations=self.controller.confirmations, manual_states=self.controller.manual_states,
            event_callback=self.simulation_updated.emit, backend=backend, allowed_vcenters=self.controller.repository.allowed_vcenters)
        self.final_confirmed.clear()
        self.show_page(8, force=True)
        self.engine_command("run")

    def engine_command(self, action, **kwargs):
        if not self.engine or self.operation_active():
            return
        reason = self._operation_block_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        if action != "rollback" and self.engine.undo_started():
            from ..executor.recovery import forward_block_reason
            self.footer_status.setText(forward_block_reason(self.controller.record_id))
            return
        if getattr(self.engine, "is_live", self.real_execution) and not self.is_live_snapshot():
            self.footer_status.setText("存档及离线数据只能模拟，不能继续旧的真实执行")
            return
        if self.real_execution:
            from ..executor.insurance import require_allowed
            try:
                require_allowed(self.engine.snapshot, self.controller.repository.allowed_vcenters)
            except PermissionError as exc:
                self.footer_status.setText(str(exc))
                return
            self.engine.allowed_vcenters = self.controller.repository.allowed_vcenters
            self.engine.environment.registry = self.controller.repository.allowed_vcenters
        self.engine.plan = deepcopy(self.plan)
        self.engine.callback = self.execution_event
        def run():
            getattr(self.engine, action)(**kwargs)
            return self.engine.report()
        worker = SimulationWorker(run, (self.vc_password, self.new_password))
        self.simulation_worker = worker
        worker.completed.connect(self.simulation_completed)
        worker.failed.connect(self.simulation_failed)
        worker.finished.connect(lambda: self.simulation_finished(worker))
        self.activity_changed.emit()
        worker.start()
        self.render()

    def execution_event(self, event):
        if self.engine and (event.get("action") in ("撤销步骤开始", "已执行撤销", "已执行模拟撤销", "撤销停止，保留现场", "模拟撤销停止，保留现场", "撤销完成", "模拟撤销完成")):
            self.controller.repository.save_execution_state(self.controller.record_id, self.engine.report())
        self.simulation_updated.emit(event)

    def simulation_completed(self, report):
        if report.get("plan") and report["plan"] != self.plan and any(e["action"] == "已确认统一网络调整" for e in report.get("events", [])):
            self.controller.plan = deepcopy(report["plan"])
            self.controller.evaluate()
            self.saved_label = "执行方案已更新，见扩容记录"
        self.controller.record_execution(report)
        if self.engine.status == "completed":
            self.acceptance_data = self.controller.acceptance(snapshot=self.engine.snapshot)
        self.render()

    def simulation_failed(self, message):
        self.footer_status.setText("执行流程未完成：" + message)
        if self.engine:
            self.controller.record_execution(self.engine.report())
        self.render()

    def simulation_finished(self, worker):
        if self.simulation_worker is worker:
            self.simulation_worker = None
            self.render()
            self.activity_changed.emit()
        worker.deleteLater()

    def simulation_progress(self, event):
        if self.page_index != 8 or self.engine is None:
            return
        progress = getattr(self, "execution_progress_label", None)
        if progress:
            try:
                progress.setText(f"当前步骤 {getattr(self.engine, 'current_step', '')}：{getattr(self.engine, 'current_substep', '')}  {self.compact(clean(event))}")
                steps = getattr(self, "execution_steps_table", None)
                if steps:
                    for index, row in enumerate(self.engine.steps):
                        if index < steps.rowCount():
                            steps.item(index, 2).setText(self.simulation_status(row.get("status", "pending")))
                            steps.item(index, 3).setText(self.display(row.get("error")) if row.get("error") else "")
            except RuntimeError:
                pass  # The user has navigated away while an update was queued.

    def pause_simulation(self):
        if self.engine:
            self.engine.pause_after_current()
            self.footer_status.setText("已请求在当前步骤完成后暂停，不中途强行中断操作。")

    def simulate_manual(self):
        if not self.engine:
            return
        reason = self._operation_block_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        if not self.real_execution:
            self.engine.environment.perform_manual("management_migration")
        self.engine_command("manual_continue")

    def confirm_final(self, code, checked, note):
        if not self.engine:
            return
        reason = self._operation_block_reason()
        if reason:
            self.footer_status.setText(reason)
            return
        if checked:
            self.final_confirmed.add(code)
        else:
            self.final_confirmed.discard(code)
        self.engine_command("confirm_final", code=code, checked=checked, note=note)

    def exit_simulation_maintenance(self):
        if self.engine and self.engine.status == "waiting_exit" and self.confirmation_dialog("exit").exec() == QDialog.Accepted:
            self.engine_command("exit_maintenance", confirm=True)

    def reconfirm_simulation(self):
        if not self.engine:
            return
        if not self.engine.reconfirmation:
            self.engine_command("prepare_reconfirmation")
            return
        if self.confirmation_dialog("reconfirm").exec() == QDialog.Accepted:
            self.engine_command("reconfirm", operator=self.controller.repository.operator, prepared=True)

    def review_changes(self, layout, changes):
        if not changes:
            return
        layout.addWidget(section("现状变化"))
        layout.addWidget(table(["配置项", "改前", "改后", "涉及对象"], [
            [row["path"], row["before"], row["after"], "、".join(row.get("objects", []))] for row in changes
        ], max_height=260))

    def rollback_simulation(self):
        if self.engine:
            dialog = self.confirmation_dialog("rollback")
            if dialog.exec() == QDialog.Accepted and self.engine.current_step < 11:
                self.engine_command("rollback", confirm=True)

    def execution_page(self, layout):
        simulated = bool(self.snapshot and self.snapshot.origin.get("mode") in ("offline", "simulation", "archive"))
        operable = simulated or self.real_execution and not self.insurance_reason()
        layout.addWidget(pill("模拟执行，不连接环境" if simulated else self.insurance_reason() or "真实环境执行 · 保险已核实", "confirm"))
        if not self.engine:
            layout.addWidget(label("在方案确认页核对检查项与人工步骤后开始执行。离线演练及存档只进入模拟；真实连接必须通过执行目标保险。"))
            return
        state = self.engine.status
        undo_locked = self.engine.undo_started()
        forward_operable = operable and not undo_locked
        progress = self.engine.undo_progress() if undo_locked else None
        undo_active = undo_locked and self.simulation_worker and self.simulation_worker.isRunning()
        error = getattr(self.engine, "error", None) or {}
        state_label = "读取失败" if error.get("raw") == READ_FAILED else self.simulation_status(state)
        layout.addWidget(label(f"状态：{'撤销进行中' if undo_active else progress['label'] if undo_locked else state_label}", title=True))
        if undo_locked:
            from ..executor.recovery import forward_block_reason, undo_resume_hint
            layout.addWidget(label(progress["summary"]))
            layout.addWidget(pill(forward_block_reason(self.controller.record_id), "confirm"))
            if state != "rolled_back":
                layout.addWidget(label(undo_resume_hint(self.controller.record_id)))
        self.execution_progress_label = label(f"当前步骤 {self.engine.current_step}：{self.engine.current_substep}")
        if hasattr(self.engine, "vmk_device_notes"):
            for note in self.engine.vmk_device_notes():
                layout.addWidget(label(note))
        layout.addWidget(self.execution_progress_label)
        if (getattr(self.engine, "error", None) or {}).get("raw") == "PlanOrStateChanged":
            self.review_changes(layout, self.engine.state_changes())
        review = getattr(self.engine, "reconfirmation", None)
        awaiting_review = bool(review and not review.get("approved", True))
        network_finding = next((f for f in self.engine.final_findings if f.code == NETWORK_CHANGE), None)
        if network_finding and state in ("waiting_confirmation", "blocked"):
            approved = network_finding.grade == "confirm" and not self.engine._pending([network_finding])
            card = CheckCard(network_finding, approved)
            card.setEnabled(not awaiting_review and forward_operable and not (self.simulation_worker and self.simulation_worker.isRunning()))
            card.confirmation.connect(self.confirm_final)
            layout.addWidget(card)
        rows = [[step.get("number"), step.get("action"), self.simulation_status(step.get("status", "pending")), self.display(step.get("error")) if step.get("error") else ""] for step in self.engine.steps]
        steps = table(["序号", "步骤", "状态", "原始报错／说明"], rows, max_height=440)
        self.execution_steps_table = steps
        layout.addWidget(steps)
        details = text_box("选择步骤行，查看写方法和参数摘要、改前改后、读回核实及开始结束时间。", 180)
        def show_details():
            index = steps.currentRow()
            if 0 <= index < len(self.engine.steps):
                details.setPlainText(self.display(clean(self.engine.steps[index])))
        steps.itemSelectionChanged.connect(show_details)
        layout.addWidget(details)
        buttons = QHBoxLayout()
        running = bool(self.simulation_worker and self.simulation_worker.isRunning())
        pause = QPushButton("在当前步骤完成后暂停")
        pause.setEnabled(running and forward_operable)
        pause.clicked.connect(self.pause_simulation)
        buttons.addWidget(pause)
        resume = QPushButton("继续执行" if self.real_execution else "继续模拟")
        resume.setEnabled(state == "paused" and not running and forward_operable)
        resume.clicked.connect(lambda: self.engine_command("resume"))
        buttons.addWidget(resume)
        exit_button = QPushButton("退出维护模式" if self.real_execution else "退出维护模式（模拟）")
        exit_button.setEnabled(state == "waiting_exit" and not running and forward_operable)
        exit_button.clicked.connect(self.exit_simulation_maintenance)
        buttons.addWidget(exit_button)
        buttons.addStretch()
        layout.addLayout(buttons)
        if state == "waiting_exit" and not undo_locked:
            layout.addWidget(pill("第 13 步已完成。新主机保持维护模式，等待用户单独确认退出。", "confirm"))
        if state == "waiting_manual" and not undo_locked:
            layout.addWidget(section("等待人工步骤", "将管理网络迁到 vDS。实际现场需核对带外控制台、上联、VLAN，并读回管理 vmk 和连接状态。"))
            button = QPushButton("已完成，去核实" if self.real_execution else "模拟完成人工迁移并读回核实")
            button.setEnabled(not running and forward_operable)
            button.clicked.connect(self.simulate_manual)
            layout.addWidget(button, alignment=Qt.AlignLeft)
        if state in ("waiting_confirmation", "blocked") and (getattr(self.engine, "error", {}) or {}).get("raw") in ("PlanOrStateChanged", "StageRecheckBlocked"):
            layout.addWidget(pill("方案或现状变化，执行已暂停。请先重新读取。", "confirm"))
            reconfirm = QPushButton("重新核查现场")
            reconfirm.setEnabled(not running and forward_operable)
            reconfirm.clicked.connect(self.reconfirm_simulation)
            layout.addWidget(reconfirm, alignment=Qt.AlignLeft)
        if awaiting_review and state == "waiting_confirmation":
            reconfirm = QPushButton("核对并确认当前方案")
            reconfirm.setEnabled(not running and forward_operable)
            reconfirm.clicked.connect(self.reconfirm_simulation)
            layout.addWidget(reconfirm, alignment=Qt.AlignLeft)
        if review and not awaiting_review and state == "waiting_confirmation" and not self.engine._pending(self.engine.final_findings):
            continued = QPushButton("重新核查完成，继续执行")
            continued.setEnabled(not running and forward_operable)
            continued.clicked.connect(lambda: self.engine_command("recheck_final"))
            layout.addWidget(continued, alignment=Qt.AlignLeft)
        if self.engine.final_findings:
            reviewed = (getattr(self.engine, "error", None) or {}).get("raw") in ("ReconfirmationRequired", "StageRecheckBlocked")
            layout.addWidget(section("重新核查结果" if reviewed else "最终检查结果"))
            self.summary(layout, self.engine.final_findings)
            for finding in self.engine.final_findings:
                if (finding.grade == "pass" and not finding.unavailable) or finding is network_finding and state in ("waiting_confirmation", "blocked"):
                    continue
                card = CheckCard(finding, finding.code in self.final_confirmed)
                if awaiting_review:
                    card.setEnabled(False)
                card.confirmation.connect(self.confirm_final)
                layout.addWidget(card)
            passed = [finding for finding in self.engine.final_findings if finding.grade == "pass" and not finding.unavailable]
            if passed:
                show_passed = QPushButton(f"展开已通过的最终检查（{len(passed)} 项）")
                show_passed.setCheckable(True)
                passed_panel = QWidget()
                passed_layout = QVBoxLayout(passed_panel)
                passed_layout.setContentsMargins(0, 0, 0, 0)
                for finding in passed:
                    passed_layout.addWidget(CheckCard(finding))
                passed_panel.hide()
                show_passed.toggled.connect(passed_panel.setVisible)
                layout.addWidget(show_passed)
                layout.addWidget(passed_panel)
        if state in ("failed", "blocked"):
            layout.addWidget(section("撤销处理" if undo_locked else "失败处理", "本记录只能续撤；请先核对异常和现场，已恢复的部分读回确认后不重复写。" if undo_locked else "出错即停，不自动回退。重试和人工处理后继续都会先读取当前状态，核实已成功的操作不会重复写。"))
            error = getattr(self.engine, "error", {}) or {}
            layout.addWidget(pill(f"任务 {error.get('task') or error.get('task_id') or '无／未开始写操作'}；原始报错：{error.get('raw') or '请查看步骤详情'}", "block"))
            layout.addWidget(label("中文解释：" + str(error.get("explanation") or "请核对当前步骤和读回结果，处理原因后继续。")))
            failed = next((step for step in self.engine.steps if step.get("status") in ("failed", "blocked", "失败")), {})
            layout.addWidget(text_box({"停在步骤": self.engine.current_step, "子步骤": self.engine.current_substep, "错误": failed.get("error") or getattr(self.engine, "error", None),
                "说明": "请查看原始报错和读回差异；处理后只允许继续撤销。" if undo_locked else "请查看原始报错和读回差异；处理原因后重试或人工处理后继续。", "新主机归属": self.engine.snapshot.get("new.ownership"), "新主机状态": self.engine.snapshot.get("new.runtime"),
                "已经改动": [{"步骤": row.get("number"), "改前": row.get("before"), "改后": row.get("after"), "写方法与参数": row.get("writes")} for row in self.engine.steps if row.get("writes")]}, 240))
            if self.engine.current_step >= 11:
                layout.addWidget(pill("主机已进入 vSAN 集群，撤销前必须评估能否安全移出。本批仅列撤销清单。", "block"))
            row = QHBoxLayout()
            for title, action in (("重试本步", "retry"), ("人工处理后继续", "manual_continue")):
                button = QPushButton(title)
                button.setEnabled(not running and forward_operable)
                button.clicked.connect(lambda _, command=action: self.engine_command(command))
                row.addWidget(button)
            layout.addLayout(row)
        if state in ("failed", "blocked", "paused", "waiting_exit"):
            rollback = QPushButton("查看撤销清单与确认")
            rollback.setEnabled(not running and operable)
            rollback.clicked.connect(self.rollback_simulation)
            layout.addWidget(rollback, alignment=Qt.AlignLeft)

    @staticmethod
    def change_summary(value):
        if isinstance(value, list) and all(isinstance(row, dict) for row in value):
            objects = []
            for row in value:
                name = row.get("device") or row.get("id") or row.get("name") or "对象"
                detail = " / ".join(str(v) for v in (row.get("ip"), "+".join(row.get("roles", []))) if v)
                objects.append(f"{name}（{detail}）" if detail else str(name))
            return f"{len(value)} 个对象：[" + "；".join(objects) + "]"
        return readable(value)[:180]

    @staticmethod
    def snapshot_summary(value):
        if isinstance(value, dict) and value.get("schema_version") == 1 and "reads" in value:
            snapshot = Snapshot.from_dict(value)
            owner = snapshot.get("new.ownership", {})
            runtime = snapshot.get("new.runtime", {})
            return f"归属 {owner.get('owner')}／位置 {owner.get('location')}／维护模式 {runtime.get('maintenance')}／磁盘组 {len(snapshot.get('new.disk_groups', []))} 个"
        return readable(value)

    @staticmethod
    def snapshot_changes(before, after):
        from ..controller import Controller
        def values(value):
            if isinstance(value, dict) and value.get("schema_version") == 1 and isinstance(value.get("reads"), dict):
                return {key: row.get("value") for key, row in value["reads"].items() if key.startswith("new.")}
            return value
        return Controller._differences(values(before), values(after))

    def edit_base(self, key, value, is_list):
        self.plan.setdefault("base", {})[key] = [v.strip() for v in value.replace("，", ",").split(",") if v.strip()] if is_list else value.strip()
        self.changed(3)
        source = getattr(self, "base_source_labels", {}).get(key)
        if source:
            source.setText("用户修改；" + source.text().split("；", 1)[-1])

    def set_plan(self, key, value, stage):
        self.plan[key] = value
        self.changed(stage)

    def network_page(self, layout):
        if self.empty(layout):
            return
        template = network_template(self.snapshot, self.plan.get("template_host", ""))
        self.vmk_fields = {}
        mode = QComboBox()
        mode.addItem("软件按方案配置", "configure")
        mode.addItem("我已手工配好新主机网络，只核对", "verify_only")
        mode.setCurrentIndex(max(0, mode.findData(self.plan.get("network", {}).get("mode", "configure"))))
        mode.currentIndexChanged.connect(lambda: self.change_network_mode(mode.currentData()))
        layout.addWidget(mode)
        if self.plan.get("network", {}).get("mode") == "verify_only":
            row = QHBoxLayout()
            bring = QPushButton("从新主机现有配置带出核对标准")
            bring.clicked.connect(self.bring_new_network)
            verify = QPushButton("核对新主机网络")
            verify.clicked.connect(self.check_new_network)
            row.addWidget(bring)
            row.addWidget(verify)
            row.addStretch()
            layout.addLayout(row)
            layout.addWidget(label("第 7、8 步仅核对，无写调用；第 10 步仍执行全部最终检查和大包 ping。"))
        layout.addWidget(section("现有节点网络模板", f"{template.get('consensus_count', 0)} 台节点一致。参考节点、上联映射和 vmk 参数均需核对。"))
        reference = QComboBox()
        for row in template.get("variants", []):
            reference.addItem(f"{row.get('name')}（{row.get('count')} 台配置一致）", row["host_id"])
        reference.setCurrentIndex(max(0, reference.findData(template.get("host_id"))))
        reference.currentIndexChanged.connect(lambda: self.change_reference(reference.currentData()))
        layout.addWidget(reference)
        layout.addWidget(table(["交换机", "类型／版本", "MTU", "上联", "绑定与故障切换"], [[sw.get("name"), f"{'vDS' if sw.get('type') == 'vds' else '标准交换机'} {sw.get('version') or ''}", sw.get("mtu"), "、".join(str(u.get("nic")) for u in sw.get("uplinks", [])), sw.get("teaming")] for sw in template.get("switches", [])]))
        layout.addWidget(table(["节点", "vmk／服务", "IP／掩码", "网关／TCP/IP 栈", "端口组／VLAN／MTU"], [[self.display(v.get("host_id")), f"{v.get('device')} / {','.join(v.get('roles', []))}", f"{v.get('ip')} / {v.get('mask')}", f"{v.get('gateway') or '无网关'} / {v.get('tcpip_stack')}", f"{v.get('portgroup')} / VLAN {v.get('vlan')} / MTU {v.get('mtu')}" ] for v in self.snapshot.get("vc.inventory", {}).get("vmks", []) if v.get("host_id") in hosts(self.snapshot)], max_height=260))
        differences = QPushButton("查看各节点完整网络与差异")
        differences.setCheckable(True)
        detail = text_box(template.get("variants", []), 220)
        detail.hide()
        differences.toggled.connect(detail.setVisible)
        layout.addWidget(differences)
        layout.addWidget(detail)
        reference_only = template.get("reference_only_differences", [])
        if reference_only:
            extra = QPushButton("展开无关网络配置差异（仅供参考，不要求确认）")
            extra.setCheckable(True)
            extra_detail = text_box(reference_only, 180)
            extra_detail.hide()
            extra.toggled.connect(extra_detail.setVisible)
            layout.addWidget(extra)
            layout.addWidget(extra_detail)
        layout.addWidget(section("新主机网卡与邻居信息"))
        pnics = self.snapshot.get("new.network", {}).get("pnics", [])
        layout.addWidget(table(["vmnic", "速率／链路", "MAC／PCI", "驱动", "当前交换机", "CDP／LLDP 邻居"], [[n.get("device"), f"{n.get('speed_mbps') if n.get('speed_mbps') is not None else '未能读取'} Mbps / {'up' if n.get('link_up') else 'down' if n.get('link_up') is False else '未能读取'}", f"{n.get('mac')}\n{n.get('pci')}", f"{n.get('driver') or '未能读取'} {n.get('driver_version') or ''}", n.get("switch") or "未使用", n.get("neighbor") or "无邻居信息" ] for n in pnics]))
        layout.addWidget(section("上联对应", "没有邻居信息时，推荐仅按链路和速率推测，请核对实际接线。"))
        form = QFormLayout()
        for index, uplink in enumerate(self.plan.get("network", {}).get("uplinks", [])):
            row = QHBoxLayout()
            combo = QComboBox()
            combo.addItem("请选择网卡", "")
            for nic in pnics:
                combo.addItem(f"{nic['device']} / {nic.get('speed_mbps', '未能读取')} Mbps / {'管理网络占用' if nic.get('management') else '可规划'}", nic["device"])
            combo.setCurrentIndex(max(0, combo.findData(uplink.get("selected_nic", ""))))
            combo.currentIndexChanged.connect(lambda _, i=index, c=combo: self.edit_uplink(i, "selected_nic", c.currentData()))
            row.addWidget(combo, 1)
            role = QComboBox()
            for text, value in (("活动", "active"), ("备用", "standby"), ("未用", "unused")):
                role.addItem(text, value)
            role.setCurrentIndex(max(0, role.findData(uplink.get("role", "active"))))
            role.currentIndexChanged.connect(lambda _, i=index, c=role: self.edit_uplink(i, "role", c.currentData()))
            row.addWidget(role)
            row.addWidget(label(uplink.get("recommendation", "请核对")))
            form.addRow(uplink["slot"], row)
        layout.addLayout(form)
        for index, switch in enumerate(self.plan.get("network", {}).get("switches", [])):
            row = QHBoxLayout()
            row.addWidget(label(f"{switch.get('name')} 负载均衡方式"))
            combo = QComboBox()
            combo.setEditable(True)
            combo.addItems(["loadbalance_srcid", "loadbalance_srcmac", "loadbalance_ip", "failover_explicit", "loadbalance_loadbased"])
            combo.setCurrentText(switch.get("teaming", {}).get("policy", "loadbalance_srcid"))
            combo.currentTextChanged.connect(lambda value, i=index: self.edit_teaming(i, value))
            row.addWidget(combo, 1)
            layout.addLayout(row)
        layout.addWidget(section("vMotion 与 vSAN 的 vmk", "IP 建议仅排除 vCenter 已知地址；必须点击“采用建议值”才会填入。"))
        vmk_columns = QHBoxLayout()
        for role, planned_vmk in self.plan.get("network", {}).get("vmks", {}).items():
            roles = planned_vmk.get("roles") or [role]
            title = " + ".join({"vmotion": "vMotion", "vsan": "vSAN"}.get(service, service) for service in roles)
            frame = QFrame()
            frame.setObjectName("checkCard")
            column = QVBoxLayout(frame)
            column.addWidget(label(title, title=True))
            vmk = self.plan.get("network", {}).get("vmks", {}).get(role, {})
            original = next((v for v in template.get("vmks", []) if set(roles) <= set(v.get("roles", []))), {})
            fields = QFormLayout()
            for key, name in (("ip", "IP 地址"), ("mask", "掩码"), ("gateway", "网关"), ("vlan", "VLAN"), ("mtu", "MTU"), ("portgroup", "端口组"), ("switch", "交换机"), ("tcpip_stack", "TCP/IP 栈")):
                if key in ("vlan", "mtu"):
                    editor = QSpinBox()
                    editor.setRange(0 if key == "vlan" else 576, 4095 if key == "vlan" else 9000)
                    editor.setValue(int(vmk.get(key) or (0 if key == "vlan" else 1500)))
                    editor.valueChanged.connect(lambda value, r=role, k=key: self.edit_vmk(r, k, value))
                else:
                    editor = QLineEdit(str(vmk.get(key) or ""))
                    editor.editingFinished.connect(lambda r=role, k=key, e=editor: self.edit_vmk(r, k, e.text().strip()))
                if key != "ip" and vmk.get(key) != original.get(key):
                    editor.setProperty("opsModified", True)
                    editor.setToolTip("和现有节点不一致，需要确认")
                self.vmk_fields[(role, key)] = editor
                fields.addRow(name, editor)
            column.addLayout(fields)
            suggestion = vmk.get("suggested_ip") or "暂无可用建议"
            use = QPushButton(f"采用建议值：{suggestion}")
            use.setEnabled(bool(vmk.get("suggested_ip")))
            use.clicked.connect(lambda _, r=role, value=vmk.get("suggested_ip"): self.use_suggestion(r, value))
            column.addWidget(use)
            probe = QPushButton("探测是否被占用（3 个包）")
            source = next((v for v in self.snapshot.get("vc.inventory", {}).get("vmks", []) if set(roles) & set(v.get("roles", [])) and subnet(v) is not None and subnet(v) == subnet(vmk)), None)
            mode = self.snapshot.origin.get("mode")
            probe.setEnabled(bool(self.reader and source and mode == "live" and vmk.get("ip")))
            probe.setToolTip("探测仅在真实连接、存在同网络 vmk 且已填写 IP 时可用；点击才发送 3 个包。")
            probe.clicked.connect(lambda _, r=role: self.probe_ip(r))
            column.addWidget(probe)
            result = self.plan.get("probe_results", {}).get(role, {})
            if result and result.get("ip") == vmk.get("ip"):
                text = "已有设备在用这个地址，请换一个" if result.get("reply") is True else "未发现占用；不代表一定没人用" if result.get("reply") is False else "未能探测：" + self.display(result.get("error") or result)
                column.addWidget(label(text))
            elif not source:
                column.addWidget(label("找不到该网络的现有 vmk，不能提供探测。"))
            elif mode != "live":
                column.addWidget(label("离线演练／存档回放不发送网络探测。"))
            vmk_columns.addWidget(frame, 1)
        layout.addLayout(vmk_columns)
        layout.addWidget(section("管理网络（只读）", "管理 IP、管理 vmk 及其上联不在软件自动修改范围。管理网络迁移到 vDS 会列为人工步骤。"))
        layout.addWidget(table(["vmk", "IP／掩码", "网关", "VLAN／MTU", "交换机／端口组"], [[v.get("device"), f"{v.get('ip')} / {v.get('mask')}", v.get("gateway") or "无", f"{v.get('vlan')} / {v.get('mtu')}", f"{v.get('switch')} / {v.get('portgroup')}" ] for v in self.snapshot.get("new.network", {}).get("vmks", []) if "management" in v.get("roles", [])]))
        layout.addWidget(section("物理交换机要求"))
        requirements = switch_requirements(self.plan)
        layout.addWidget(text_box(requirements or "完成上联与 vmk 规划后生成。", 110))
        copy = QPushButton("复制交换机要求")
        copy.clicked.connect(lambda: QApplication.clipboard().setText(switch_requirements(self.plan)))
        layout.addWidget(copy, alignment=Qt.AlignLeft)
        self.cards(layout, self.page_findings())

    def change_network_mode(self, mode):
        self.plan.setdefault("network", {})["mode"] = mode
        self.changed(4)
        self.render()

    def bring_new_network(self):
        current = self.snapshot.get("new.network", {})
        for mapping in self.plan.get("network", {}).get("uplinks", []):
            switch = next((s for s in current.get("switches", []) if s.get("name") == mapping.get("switch")), {})
            uplink = next((u for u in switch.get("uplinks", []) if isinstance(u, dict) and u.get("name") == mapping.get("name")), None)
            if uplink:
                mapping["selected_nic"] = uplink.get("nic", "")
                mapping["role"] = uplink.get("role", mapping.get("role"))
        for key, planned in self.plan.get("network", {}).get("vmks", {}).items():
            roles = set(planned.get("roles") or [key])
            existing = next((v for v in current.get("vmks", []) if roles <= set(v.get("roles", [])) and "management" not in v.get("roles", [])), None)
            if existing:
                for field in ("ip", "mask", "gateway", "mtu", "vlan", "portgroup", "switch", "tcpip_stack", "switch_type"):
                    if field in existing:
                        planned[field] = deepcopy(existing[field])
        self.changed(4)
        self.render()

    def check_new_network(self):
        if self.execution_running():
            return
        if self.reader and self.snapshot.origin.get("mode") == "live":
            def work(worker):
                self.reader.progress = worker.progress.emit
                self.reader.cancelled = worker.cancel_event.is_set
                return self.reader.read_new_host(self.snapshot, self.new_address or self.snapshot.origin.get("new_host", ""), self.new_password,
                                                 timeout=self.controller.repository.read_timeout)
            def complete(snapshot):
                require_read(snapshot, focused=True, previous=self.snapshot)
                self.controller.recheck(snapshot)
                self.render()
            self.start_worker(work, complete)
        else:
            self.controller.evaluate()
            self.render()

    def execution_running(self):
        if self._closing:
            return True
        running = self.operation_active()
        if running:
            self.footer_status.setText("正在执行当前步骤。请先在步骤完成后暂停，再切换环境或重新读取。")
        return running

    def reset_execution_context(self):
        if self.engine:
            closer = getattr(self.engine.environment, "close", None)
            if callable(closer):
                try:
                    closer()
                except Exception as exc:
                    self.controller._event("关闭执行会话未完成", {"error_type": type(exc).__name__, "说明": "请核对会话是否已登出；未自动重连"})
        self.engine = None
        self.real_execution = False
        self.final_confirmed.clear()


class ExpansionWindow(QMainWindow):
    """Standalone shell; the panel can be placed in a host stacked widget."""
    change_summary = staticmethod(ExpansionPanel.change_summary)
    snapshot_summary = staticmethod(ExpansionPanel.snapshot_summary)
    snapshot_changes = staticmethod(ExpansionPanel.snapshot_changes)
    def __init__(self, controller=None, offline=None):
        super().__init__()
        self.panel = ExpansionPanel(controller=controller, offline=offline)
        self.setCentralWidget(self.panel)
        self.resize(1480, 960)
        self.setMinimumSize(1060, 720)
        self.setWindowTitle(self.panel.windowTitle())

    def __getattr__(self, name):
        panel = self.__dict__.get("panel")
        if panel is not None and hasattr(panel, name):
            return getattr(panel, name)
        raise AttributeError(name)

    def __getattribute__(self, name):
        if name not in ("__dict__", "panel", "__class__"):
            state = object.__getattribute__(self, "__dict__")
            panel = state.get("panel")
            if panel is not None and (name in panel.__dict__ or name in ExpansionPanel.__dict__) and name not in ("closeEvent",):
                return getattr(panel, name)
        return super().__getattribute__(name)

    def __setattr__(self, name, value):
        panel = self.__dict__.get("panel")
        if panel is not None and name != "panel" and (name in panel.__dict__ or name in ExpansionPanel.__dict__):
            setattr(panel, name, value)
        else:
            super().__setattr__(name, value)

    def render(self, *args, **kwargs):
        if not args and not kwargs:
            return self.panel.render()
        return super().render(*args, **kwargs)

    def styleSheet(self):
        return self.panel.styleSheet()

    def closeEvent(self, event):
        self.panel.closeEvent(event)
