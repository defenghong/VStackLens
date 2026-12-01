"""Embeddable disk-maintenance workbench."""
from __future__ import annotations

from threading import Event
from uuid import uuid4

from PySide6.QtCore import QThread, QTimer, Qt, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QButtonGroup, QCheckBox, QComboBox, QFrame, QGridLayout,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QInputDialog, QMainWindow, QMessageBox, QPlainTextEdit, QPushButton, QRadioButton, QTabWidget,
    QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget,
)

from vstacklens.desktop.ops_controls import EnvironmentPicker, ExecutionTargets
from vstacklens.vsan_expansion.model import clean

from ..checks.rules import VXRAIL_GUIDANCE, migration_check
from ..executor.engine import Engine, REMOVE_REVIEW_STATES, TERMINAL
from ..executor.live_backend import LiveWriteBackend
from ..executor.preflight import run_preflight
from ..executor.scenarios import SCENARIOS, fixture
from ..model import ACCESS, Approval, MODES, normalize_address, size
from ..planning import create_plan
from ..planning.plan import PREPARATION, STEPS
from ..readers import Credentials, LiveReader
from ..store import Repository


def label(text="", name=None):
    widget = QLabel(text)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setWordWrap(True)
    widget.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
    if name:
        widget.setObjectName(name)
    return widget


def button(text, action, *, primary=False):
    widget = QPushButton(text)
    if primary:
        widget.setObjectName("primaryButton")
    widget.clicked.connect(action)
    return widget


def table(headers, stretch=()):
    result = QTableWidget(0, len(headers))
    result.setHorizontalHeaderLabels(headers)
    result.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    result.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    result.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    result.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    result.verticalHeader().hide()
    for column in range(len(headers)):
        result.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeMode.Stretch if column in stretch else QHeaderView.ResizeMode.ResizeToContents)
    return result


def cell(value):
    text = "未读到" if value is None or value == "" else str(value)
    item = QTableWidgetItem(text)
    item.setToolTip(text)
    return item


class Worker(QThread):
    result = Signal(object)
    failure = Signal(str)
    update = Signal(dict)

    def __init__(self, parent, task, secrets=()):
        super().__init__(parent)
        self.task = task
        self.secrets = secrets

    def run(self):
        try:
            self.result.emit(self.task(self.update.emit))
        except Exception as exc:
            self.failure.emit(str(clean(str(exc), self.secrets)))
        finally:
            self.task = None
            self.secrets = ()


class DiskMaintenancePanel(QWidget):
    activity_changed = Signal()

    def __init__(self, parent=None, *, repository=None, reader_factory=LiveReader, offline=None,
                 embedded=False, environments=None, operation_guard=None):
        super().__init__(parent)
        self._environments = environments
        self._operation_guard = operation_guard
        self._operation_job = False
        self._continue_pending = False
        self._closing = False
        self.repository = repository or Repository()
        self.reader_factory = reader_factory
        self.reader = None
        self.snapshot = None
        self.scenario = None
        self.engine = None
        self.worker = None
        self._on_result = None
        self._target = None
        self._updating = False
        self._current_findings = []
        self._shown_candidates = None
        self._plan_ids = {}
        self._estimate_pause = None

        outer = QVBoxLayout(self)
        outer.setContentsMargins(22, 16, 22, 18)
        outer.setSpacing(10)
        header = QHBoxLayout()
        if not embedded:
            header.addWidget(label("磁盘维护", "sectionTitle"), 1)
        self.origin = label("请选择 vCenter 或离线演练", "mutedText")
        self.origin.setWordWrap(False)
        header.addWidget(self.origin)
        outer.addLayout(header)
        self.status = label()
        self.status.hide()
        outer.addWidget(self.status)
        self.pages = QTabWidget()
        self.pages.setProperty("pageTabs", True)
        self.pages.addTab(self._preparation_page(), "前置准备")
        self.pages.addTab(self._execution_page(), "自动执行")
        outer.addWidget(self.pages, 1)
        self.timer = QTimer(self)
        self.timer.setInterval(1000)
        self.timer.timeout.connect(self._monitor)
        if offline:
            self.scenario_list.setCurrentIndex(self.scenario_list.findData(offline))
            self.load_offline()
        self._refresh_controls()

    def _preparation_page(self):
        self.prep_tabs = QTabWidget()
        self.prep_tabs.addTab(self._environment_page(), "目标环境")
        self.prep_tabs.addTab(self._checks_page(), "预检与准备")
        self.prep_tabs.addTab(self._plan_page(), "迁移方式与方案")
        return self.prep_tabs

    def _environment_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        connect = QHBoxLayout()
        self.address = QLineEdit()
        self.address.setPlaceholderText("vCenter 地址")
        self.username = QLineEdit()
        self.username.setPlaceholderText("管理员账号")
        self.password = QLineEdit()
        self.password.setPlaceholderText("本次会话密码")
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        for field in (self.address, self.username):
            field.textEdited.connect(self.password.clear)
        self.environment_picker = None
        if self._environments is not None:
            profiles = QHBoxLayout()
            profiles.addWidget(label("环境档案"))
            self.environment_picker = EnvironmentPicker(self._environments, self._fill_environment)
            profiles.addWidget(self.environment_picker, 1)
            layout.addLayout(profiles)
        self.discover_button = button("连接并读取集群", self.connect_reader, primary=True)
        for widget in (self.address, self.username, self.password, self.discover_button):
            connect.addWidget(widget)
        layout.addLayout(connect)
        self.execution_targets = ExecutionTargets(
            lambda: self.repository.allowed_vcenters,
            lambda entries: self.repository.save_settings(self.repository.operator, entries),
            normalize_address,
            lambda: not (self._closing or self.worker is not None or self.operation_active()),
        )
        self.execution_targets.changed.connect(self._allowed_targets_changed)
        layout.addWidget(self.execution_targets)
        offline = QHBoxLayout()
        offline.addWidget(label("离线演练"))
        self.scenario_list = QComboBox()
        for key, title in SCENARIOS.items():
            self.scenario_list.addItem(f"{key}  {title}", key)
        offline.addWidget(self.scenario_list, 1)
        self.offline_button = button("载入演练", self.load_offline)
        offline.addWidget(self.offline_button)
        layout.addLayout(offline)
        targets = QHBoxLayout()
        self.clusters, self.hosts = QComboBox(), QComboBox()
        self.clusters.setAccessibleName("集群")
        self.hosts.setAccessibleName("主机")
        self.read_button = button("读取所选集群", self.read_cluster)
        for text, combo in (("集群", self.clusters), ("主机", self.hosts)):
            targets.addWidget(label(text))
            targets.addWidget(combo, 1)
        targets.addWidget(self.read_button)
        layout.addLayout(targets)
        self.overview = label("选择集群、主机和目标盘")
        layout.addWidget(self.overview)
        self.disks = table(["设备标识", "序列号", "角色", "磁盘组", "容量", "介质", "运行／资格", "盘位"], (0, 1, 3, 6, 7))
        layout.addWidget(self.disks, 1)
        self.inspect_button = button("查看专项预检", self.show_checks, primary=True)
        layout.addWidget(self.inspect_button, alignment=Qt.AlignmentFlag.AlignRight)
        self.hosts.currentIndexChanged.connect(self._host_changed)
        self.clusters.currentIndexChanged.connect(self._cluster_changed)
        self.disks.itemSelectionChanged.connect(self._target_changed)
        return page

    def _fill_environment(self, address, username):
        self.address.setText(address)
        self.username.setText(username)
        self.password.clear()

    def _allowed_targets_changed(self):
        if not self._registered(self.snapshot):
            self.live_mode.setChecked(False)
        self._refresh_controls()

    def _checks_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 16)
        self.check_title = label("请选择目标盘", "sectionTitle")
        layout.addWidget(self.check_title)
        self.check_table = table(["判定", "检查项", "现状", "处理"], (2, 3))
        self.check_table.setMinimumHeight(170)
        layout.addWidget(self.check_table, 1)
        self.check_detail = label("选择检查项查看判定标准与影响。", "mutedText")
        layout.addWidget(self.check_detail)
        self.check_table.itemSelectionChanged.connect(self._check_selected)
        confirmations = QGridLayout()
        self.prep_checks = {}
        for index, (code, (required, title)) in enumerate(PREPARATION.items()):
            box = QCheckBox(("必须 · " if required else "建议 · ") + title)
            box.toggled.connect(self._refresh_controls)
            self.prep_checks[code] = box
            confirmations.addWidget(box, index // 2, index % 2)
        layout.addLayout(confirmations)
        row = QHBoxLayout()
        self.operator = QLineEdit()
        self.operator.setPlaceholderText(f"留空取自设置 · {self.repository.operator}")
        self.party = QComboBox()
        self.party.addItems(["工程师", "客户"])
        self.method = QComboBox()
        self.method.addItem("明确选择换盘方式", None)
        self.method.addItem("热插拔", "hot_swap")
        self.method.addItem("人工关机／开机", "powered_off")
        self.risk_note = QLineEdit()
        self.risk_note.setPlaceholderText("定位依据或已有维护的发起人及原因")
        for widget in (label("确认方"), self.party, label("确认人"), self.operator, self.method, self.risk_note):
            row.addWidget(widget)
        layout.addLayout(row)
        self.risk_list = QListWidget()
        self.risk_list.setAccessibleName("逐项风险确认")
        self.risk_list.setMaximumHeight(110)
        self.risk_list.itemChanged.connect(self._refresh_controls)
        layout.addWidget(self.risk_list)
        self.plan_button = button("查看迁移方式与方案", lambda: self.prep_tabs.setCurrentIndex(2), primary=True)
        layout.addWidget(self.plan_button, alignment=Qt.AlignmentFlag.AlignRight)
        for widget in (self.operator, self.risk_note):
            widget.textChanged.connect(self._refresh_controls)
        self.method.currentIndexChanged.connect(self._refresh_controls)
        self.party.currentIndexChanged.connect(self._refresh_controls)
        return page

    def _plan_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(14)
        self.plan_target = label("请选择目标盘", "sectionTitle")
        layout.addWidget(self.plan_target)
        options = QHBoxLayout()
        self.mode_group = QButtonGroup(self)
        self.mode_buttons, self.estimates = {}, {}
        for key, title in MODES.items():
            card = QFrame()
            card.setObjectName("sectionCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(16, 12, 16, 12)
            choice = QRadioButton(title)
            self.mode_group.addButton(choice)
            self.mode_buttons[key] = choice
            choice.toggled.connect(self._mode_changed)
            card_layout.addWidget(choice)
            detail = label("预估未读到")
            self.estimates[key] = detail
            card_layout.addWidget(detail, 1)
            options.addWidget(card, 1)
        layout.addLayout(options)
        read_options = QHBoxLayout()
        self.estimate_button = button("读取 vCenter 已有预估", self.read_estimates)
        self.preflight_button = button("运行数据迁移预检", self.preflight)
        self.pause_preflight = button("暂停预检观察", self._pause_estimates)
        for item in (self.estimate_button, self.preflight_button, self.pause_preflight):
            read_options.addWidget(item)
        read_options.addStretch()
        layout.addLayout(read_options)
        self.live_mode = QCheckBox("显式开启真实执行")
        self.live_mode.toggled.connect(self._refresh_controls)
        self.live_target = label("", "mutedText")
        layout.addWidget(self.live_mode)
        layout.addWidget(self.live_target)
        self.repair_note = label("", "mutedText")
        layout.addWidget(self.repair_note)
        self.migration_confirm = QCheckBox("已核对所选迁移方式及本次预估")
        self.migration_confirm.toggled.connect(self._refresh_controls)
        layout.addWidget(self.migration_confirm)
        self.plan_status = label()
        layout.addWidget(self.plan_status)
        steps = table(["计划步骤", "参与方"], (0,))
        steps.setRowCount(len(STEPS))
        for row, (number, title) in enumerate(STEPS.items()):
            steps.setItem(row, 0, cell(f"{number:02}  {title}"))
            steps.setItem(row, 1, cell("工程师确认" if number in {1, 2, 8, 12} else
                                     "现场人员" if number == 6 else "软件"))
        self.plan_steps = steps
        layout.addWidget(steps, 1)
        self.start_button = button("开始执行（模拟）", self.start, primary=True)
        layout.addWidget(self.start_button, alignment=Qt.AlignmentFlag.AlignRight)
        return page

    def _execution_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(16, 14, 16, 16)
        layout.setSpacing(12)
        reload_row = QHBoxLayout()
        self.record_id = QLineEdit()
        self.record_id.setPlaceholderText("输入本模块离线记录编号")
        self.load_record_button = button("打开记录", self.load_record)
        reload_row.addWidget(self.record_id, 1)
        reload_row.addWidget(self.load_record_button)
        layout.addLayout(reload_row)
        self.run_target = label("尚未开始", "sectionTitle")
        self.run_status = label()
        self.metrics = label()
        self.repair_timer = label("", "mutedText")
        for widget in (self.run_target, self.run_status, self.metrics, self.repair_timer):
            layout.addWidget(widget)
        middle = QHBoxLayout()
        self.step_table = table(["执行步骤", "状态"], (0,))
        self.step_table.setRowCount(len(STEPS))
        for row, (number, title) in enumerate(STEPS.items()):
            self.step_table.setItem(row, 0, cell(f"{number:02}  {title}"))
            self.step_table.setItem(row, 1, cell("待执行"))
        middle.addWidget(self.step_table, 5)
        detail = QVBoxLayout()
        detail.addWidget(label("盘点与新盘核验", "sectionTitle"))
        self.inventory_state = label("待读取")
        self.new_choices = QComboBox()
        self.new_choices.setAccessibleName("明确选择新盘")
        self.new_choices.currentIndexChanged.connect(self._select_new_info)
        self.new_summary = label()
        self.acceptance = label("", "mutedText")
        self.clear_check = QCheckBox("确认清理所示新盘的分区")
        self.nested_check = QCheckBox("已核对 HCL 兼容性或盘位缺项（嵌套虚拟盘通常读不到）")
        self.locate_check = QCheckBox("模拟定位已选新盘")
        self.new_button = button("确认新盘", self.confirm_new)
        self.swap_button = button("记录构造现场换盘", self.confirm_swap)
        self.review_button = button("核对差异并确认", self.reconfirm)
        self.review_details = label("", "mutedText")
        self.removal_details = QPlainTextEdit()
        self.removal_details.setReadOnly(True)
        self.removal_details.setAccessibleName("目标盘对象与组件读回")
        self.removal_details.setMaximumHeight(200)
        self.review_note = QLineEdit()
        self.review_note.setPlaceholderText("填写重新核验的依据")
        for widget in (self.inventory_state, self.swap_button, self.new_choices, self.new_summary, self.clear_check,
                       self.nested_check, self.locate_check, self.new_button, self.review_details, self.removal_details, self.review_note,
                       self.review_button, self.acceptance):
            detail.addWidget(widget)
        detail.addStretch(1)
        middle.addLayout(detail, 4)
        layout.addLayout(middle, 1)
        footer = QHBoxLayout()
        self.continue_button = button("继续执行", self.continue_run, primary=True)
        self.pause_button = button("暂停", self.pause_run)
        self.undo_button = button("审阅撤销", self.undo_run)
        self.exit_button = button("退出维护模式", self.exit_run)
        for widget in (self.continue_button, self.pause_button, self.undo_button):
            footer.addWidget(widget)
        footer.addStretch(1)
        footer.addWidget(self.exit_button)
        layout.addLayout(footer)
        return page

    def _message(self, text):
        self.status.setText(text)
        self.status.setVisible(bool(text))

    def _job(self, task, callback, *, message, failure=None, operation=False, secrets=()):
        if self.worker is not None or self._closing:
            return False
        if operation and (reason := self._operation_block_reason()):
            self._message(reason)
            return False
        self._on_result = callback
        self._operation_job = operation
        credentials = getattr(self.reader, "credentials", None)
        self.worker = Worker(self, task, (*secrets, getattr(credentials, "password", ""), self.password.text()))
        self.worker.result.connect(self._completed_job, Qt.ConnectionType.QueuedConnection)
        self.worker.failure.connect(failure or self._message, Qt.ConnectionType.QueuedConnection)
        self.worker.update.connect(self._show_progress, Qt.ConnectionType.QueuedConnection)
        self.worker.finished.connect(self._worker_finished)
        self._message(message)
        self._refresh_controls()
        if operation:
            self.activity_changed.emit()
        self.worker.start()
        return True

    def _completed_job(self, result):
        if not self._closing:
            self._message("")
            self._on_result(result)

    def _worker_finished(self):
        job, self.worker = self.worker, None
        operation, self._operation_job = self._operation_job, False
        self._on_result = None
        self._estimate_pause = None
        job.deleteLater()
        self._refresh_controls()
        if operation:
            self.activity_changed.emit()

    def connect_reader(self):
        if self.worker is not None or self._closing:
            return
        password = self.password.text()
        try:
            reader = self.reader_factory(Credentials(self.address.text().strip(), self.username.text().strip(), password))
        except ValueError as exc:
            self._message(str(clean(str(exc), (password,))))
            return
        self.password.clear()
        self.reader = None
        self.execution_targets.set_target()
        self.snapshot, self.scenario = None, None
        self.clusters.clear()
        self.hosts.clear()
        self.origin.setText("正在读取 vCenter")
        def discovered(value):
            self.reader = reader
            self.execution_targets.set_target(value["address"], value.get("instance_uuid"))
            self.clusters.clear()
            for cluster in value["clusters"]:
                self.clusters.addItem(cluster["name"], cluster["id"])
            self.origin.setText(f"真实只读 · {value['address']} · vCenter {value['version'] or '未读到'}")
            self._message("选择集群并读取")
        self._job(lambda _signal: reader.discover(), discovered, message="正在读取 vCenter 集群", secrets=(password,))

    def read_cluster(self):
        reader, cluster = self.reader, self.clusters.currentData()
        if reader and cluster:
            self._job(lambda _signal: reader.read(cluster), self.use_snapshot, message="正在读取选定集群")

    def load_offline(self):
        scenario = self.scenario_list.currentData()
        self.reader = None
        self.password.clear()
        self.use_snapshot(fixture(scenario), scenario)
        self._message("")

    def use_snapshot(self, snapshot, scenario=None):
        self.snapshot, self.scenario = snapshot, scenario
        if snapshot.origin == "live" and not scenario and self.reader is not None:
            self.execution_targets.set_target(snapshot.address, snapshot.instance_uuid)
        else:
            self.execution_targets.set_target()
        self._updating = True
        self.live_mode.setChecked(False)
        index = self.clusters.findData(snapshot.cluster_id)
        if scenario or index < 0:
            self.clusters.clear()
            self.clusters.addItem(snapshot.cluster_name, snapshot.cluster_id)
        else:
            self.clusters.setCurrentIndex(index)
        self.hosts.clear()
        for host in snapshot.hosts or []:
            self.hosts.addItem(f"{host.name} · {host.version or '未读到'}", host.id)
        self._updating = False
        source = "离线演练" if scenario else "vCenter"
        self.origin.setText(f"{source} · {snapshot.cluster_name} · {snapshot.address}")
        notice = VXRAIL_GUIDANCE if snapshot.vxrail else "暂不支持 ESA" if snapshot.architecture == "ESA" else ""
        sync = snapshot.sync
        self.overview.setText(f"{notice + ' · ' if notice else ''}vSAN {snapshot.architecture or '未读到'}   "
                              f"健康 {snapshot.health_color or '未读到'}   "
                              f"同步 {sync.objects if sync and sync.objects is not None else '未读到'} 个 / {size(sync.bytes if sync else None)}"
                              f"   可用容量 {size(snapshot.capacity_free)}")
        self._host_changed()

    def _cluster_changed(self):
        if self._updating:
            return
        if self.snapshot and self.snapshot.cluster_id != self.clusters.currentData():
            self.snapshot, self.scenario = None, None
            self.hosts.clear()
            self.overview.setText("请读取新选中的集群")
            self._host_changed()
        self._refresh_controls()

    def _host_changed(self):
        if self._updating:
            return
        self._updating = True
        host = self.snapshot.host(self.hosts.currentData()) if self.snapshot else None
        disks = host.disks or [] if host else []
        self.disks.setRowCount(len(disks))
        self.disks.clearSelection()
        for row, disk in enumerate(disks):
            group = disk.group_id
            health = "未读到" if disk.state is None else {
                "healthy": "正常", "missing": "已消失", "pdl": "永久设备丢失", "failed": "故障"
            }[disk.state]
            qualification = "已有分区" if disk.qualification == "ineligible_partitions" else disk.qualification
            values = (disk.name, disk.serial, {"cache": "缓存", "capacity": "容量"}.get(disk.role), group,
                      size(disk.capacity), disk.media, " / ".join(filter(None, (health, disk.health, qualification))), disk.slot)
            for column, value in enumerate(values):
                item = cell(value)
                item.setData(Qt.ItemDataRole.UserRole, disk.name)
                self.disks.setItem(row, column, item)
        self._updating = False
        self._target_changed()

    def _clear_mode(self):
        self.mode_group.setExclusive(False)
        for choice in self.mode_buttons.values():
            choice.setChecked(False)
        self.mode_group.setExclusive(True)

    def _target_changed(self):
        if self._updating:
            return
        items = self.disks.selectedItems()
        self._target = items[0].data(Qt.ItemDataRole.UserRole) if items else None
        self._updating = True
        self._clear_mode()
        self.migration_confirm.setChecked(False)
        for box in self.prep_checks.values():
            box.setChecked(False)
        self.risk_note.clear()
        self.method.setCurrentIndex(0)
        self._updating = False
        self._render_target()

    def _mode_changed(self, checked):
        if checked and not self._updating:
            self.migration_confirm.setChecked(False)
            self._render_target()

    def _plan(self):
        if not self.snapshot or not self._target or not self.hosts.currentData():
            return None
        plan = create_plan(self.snapshot, host_id=self.hosts.currentData(), disk_name=self._target, scenario=self.scenario)
        key = (self.snapshot.environment, plan.host_id, plan.disk_name)
        plan.id = self._plan_ids.setdefault(key, uuid4().hex)
        plan.migration = next((key for key, widget in self.mode_buttons.items() if widget.isChecked()), None)
        plan.replacement_method = self.method.currentData()
        plan.preparation = {code: self._approval(box.isChecked()) for code, box in self.prep_checks.items()}
        plan.migration_approval = self._approval(self.migration_confirm.isChecked())
        for index in range(self.risk_list.count()):
            item = self.risk_list.item(index)
            approval = self._approval(item.checkState() == Qt.CheckState.Checked)
            approval.context = item.data(Qt.ItemDataRole.UserRole + 1)
            plan.risks[item.data(Qt.ItemDataRole.UserRole)] = approval
        return plan.seal_input(self.repository.operator)

    def _approval(self, confirmed=True):
        return Approval(confirmed=confirmed, by=self.operator.text().strip(), party=self.party.currentText(), note=self.risk_note.text().strip())

    def _render_target(self):
        plan = self._plan()
        host, disk, group = plan.target() if plan else (None, None, None)
        self._updating = True
        self._current_findings = sorted(plan.required_findings() if plan else [],
                                        key=lambda row: {"block": 0, "confirm": 1, "pass": 2}[row.grade])
        self.check_table.setRowCount(len(self._current_findings))
        prior = {self.risk_list.item(i).data(Qt.ItemDataRole.UserRole + 1): self.risk_list.item(i).checkState()
                 for i in range(self.risk_list.count())}
        self.risk_list.clear()
        for index, row in enumerate(self._current_findings):
            for column, value in enumerate((row.label, f"{row.code} {row.title}", row.current, row.remedy)):
                self.check_table.setItem(index, column, cell(value))
            if row.grade == "confirm":
                context = plan.risk_context(row)
                entry = QListWidgetItem(f"{row.code}  {row.title} · {row.current}")
                entry.setFlags(entry.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                entry.setCheckState(prior.get(context, Qt.CheckState.Unchecked))
                entry.setData(Qt.ItemDataRole.UserRole, row.code)
                entry.setData(Qt.ItemDataRole.UserRole + 1, context)
                self.risk_list.addItem(entry)
        self.risk_list.setVisible(self.risk_list.count() > 0)
        scope = f"{self.snapshot.cluster_name} / {host.name} / {disk.name}" if disk else "请选择目标盘"
        self.check_title.setText(scope)
        required_media = ("闪存" if group.all_flash else "HDD") if group and group.all_flash is not None else "未读到"
        self.plan_target.setText(scope if not disk else
            f"{scope}\n{plan.path_kind} · 原组 {group.id if group else '未读到'} · {disk.slot or '盘位未读到'}\n"
            f"备件要求  至少 {size(disk.capacity)} · {required_media} · 同一主机、无占用、通过 vSAN 资格检查")
        for key, choice in self.mode_buttons.items():
            estimate = host.estimates.get(key) if host else None
            row = migration_check(self.snapshot, host, key) if host else None
            matching = not host or not host.maintenance or host.maintenance_mode == key
            choice.setEnabled(bool(row and row.grade != "block" and matching))
            if not estimate:
                detail = "预估未读到"
            else:
                impacted = lambda values: "未读到" if values is None else "、".join(values) or "无"
                detail = (f"{'可选' if choice.isEnabled() else '不可选'} · {estimate.reason or (row.remedy if row.grade == 'block' else row.label)}\n"
                          f"迁移 {size(estimate.bytes_to_move)} · 预计剩余 {size(estimate.free_after)}\n"
                          f"降级对象 {impacted(estimate.degraded)}\n单副本对象 {impacted(estimate.single_copy)}\n"
                          f"预计耗时 {str(estimate.eta_seconds) + ' 秒' if estimate.eta_seconds is not None else '未读到'}")
            if not matching:
                prefix = "主机已在维护，迁移方式未读到" if host.maintenance_mode is None else "与主机当前实际维护方式不符"
                detail = prefix + "\n" + detail
            self.estimates[key].setText(detail)
        delay = self.snapshot.repair_delay_minutes if self.snapshot else None
        self.repair_note.setText(f"确保可访问时的对象修复延迟 {delay} 分钟。届时 vSAN 可能开始在其他主机重建。"
                                 if delay is not None else "对象修复延迟未读到。产品默认参考值为 60 分钟。")
        self._updating = False
        self._refresh_controls()

    def _check_selected(self):
        index = self.check_table.currentRow()
        if 0 <= index < len(self._current_findings):
            row = self._current_findings[index]
            self.check_detail.setText(f"{row.code}  {row.title}\n标准  {row.requirement}\n影响  {row.impact}\n处理  {row.remedy}")

    def show_checks(self):
        self._render_target()
        self.prep_tabs.setCurrentIndex(1)

    def read_estimates(self):
        if self.reader and self.snapshot and self._target and (host := self.snapshot.host(self.hosts.currentData())):
            reader, snapshot = self.reader, self.snapshot
            disk_name = self._target
            def loaded(observed):
                if self.snapshot is not snapshot or observed.environment != snapshot.environment:
                    self._message("预估来源与当前对象不一致")
                    return
                fresh = observed.host(host.id)
                if not fresh or fresh.uuid != host.uuid or not fresh.disk(disk_name):
                    self._message("预估主机或目标盘身份未核实")
                    return
                old = host.disk(disk_name)
                actual = fresh.disk(disk_name)
                if not old.same_device(actual) or old.vsan_uuid != actual.vsan_uuid or old.group_id != actual.group_id:
                    self._message("预估对象已变化，请重新读取集群")
                    return
                self._replace_estimates(fresh.estimates)
                snapshot.dependencies = observed.dependencies
                self._render_target()
            self._job(lambda _signal: reader.probe(snapshot.cluster_id, host.id, disk_name),
                      loaded, message="正在读取目标主机已有的数据迁移预估")

    def _replace_estimates(self, estimates):
        self._updating = True
        self.snapshot.host(self.hosts.currentData()).estimates = estimates
        self._clear_mode()
        self.migration_confirm.setChecked(False)
        self._updating = False
        self._render_target()

    def _registered(self, snapshot):
        return bool(snapshot and snapshot.origin == "live" and snapshot.environment[:2] in self.repository.allowed_vcenters)

    def _can_live(self, snapshot):
        return bool(self.live_mode.isChecked() and self.reader and self._registered(snapshot)
                    and self.snapshot and self.snapshot.environment == snapshot.environment)

    def preflight(self):
        plan = self._plan()
        if not plan or not self.reader or not self.preflight_button.isEnabled():
            return
        previous = self.repository.load_resource_round(plan.id)
        resume = bool(previous and previous.state in {"open", "paused", "read_failed", "external_paused"})
        reason = ""
        if previous and not resume:
            reason, ok = QInputDialog.getText(self, "重新运行预检", "填写重新运行的原因")
            if not ok or not reason.strip():
                return
        prompt = ("继续读回保存的同一轮 Task？" if resume else
                  "在所选 vCenter 依次运行两种迁移方式的资源检查？")
        if QMessageBox.question(self, "数据迁移预检", prompt + f"\n{plan.baseline.address} / {plan.host_id}") != QMessageBox.StandardButton.Yes:
            return
        approval = self._approval()
        reader = self.reader
        pause = Event()
        self._estimate_pause = pause
        def run(signal):
            return run_preflight(LiveWriteBackend(self.repository, reader, plan), approval,
                                 reason=reason, resume=resume, pause=pause,
                                 update=lambda row: signal({"preflight": row.message or f"资源检查轮次 {row.id}"}))
        def complete(result):
            if result.state in {"completed", "external_results"}:
                self._replace_estimates(result.estimates)
            self._message(result.message)
        if not self._job(run, complete, message="正在获取资源预检结果", operation=True):
            self._estimate_pause = None

    def _pause_estimates(self):
        if self._estimate_pause:
            self._estimate_pause.set()

    def _refresh_controls(self):
        if self._updating:
            return
        busy = self.worker is not None or self._continue_pending or self._closing
        operation_reason = self._operation_block_reason()
        self.discover_button.setEnabled(not busy)
        self.offline_button.setEnabled(not busy)
        for widget in (self.clusters, self.hosts, self.disks, self.scenario_list):
            widget.setEnabled(not busy)
        if self.environment_picker is not None:
            self.environment_picker.setEnabled(not busy)
        self.execution_targets.refresh()
        self.read_button.setEnabled(not busy and self.reader is not None and self.clusters.currentData() is not None)
        self.load_record_button.setEnabled(not busy)
        self.inspect_button.setEnabled(not busy and bool(self._target))
        self.estimate_button.setEnabled(not busy and self.reader is not None and self.hosts.currentData() is not None)
        plan = self._plan()
        errors = plan.approval_errors() if plan else ["请选择目标盘"]
        live = bool(self.snapshot and self.snapshot.origin == "live")
        target_host = self.snapshot.host(self.hosts.currentData()) if self.snapshot else None
        self.live_mode.setVisible(live)
        self.live_mode.setEnabled(not busy and self._registered(self.snapshot) and not self.snapshot.vxrail if live else False)
        self.live_target.setText(f"vCenter {self.snapshot.address} / {self.snapshot.instance_uuid}" if live else "")
        self.live_target.setVisible(live)
        self.preflight_button.setEnabled(bool(not busy and not operation_reason and plan and self.reader and self._registered(self.snapshot)
            and self.snapshot.vxrail is False and target_host and target_host.maintenance is False))
        self.preflight_button.setVisible(live)
        self.pause_preflight.setVisible(busy and self._estimate_pause is not None)
        if plan and live and not self._can_live(plan.baseline):
            errors.insert(0, "真实执行需要本次明确开启，且地址和实例在允许清单内")
        if operation_reason:
            errors.insert(0, operation_reason)
        self.start_button.setEnabled(not busy and bool(self.scenario or (live and self._can_live(self.snapshot))) and not errors)
        self.start_button.setText("开始真实执行" if live else "开始执行（模拟）")
        self.plan_status.setText("\n".join(errors[:4]) if errors else
                                "前置条件已核对，可开始真实执行" if live else "前置条件已核对，可开始离线演练")
        self.start_button.setToolTip("\n".join(errors))
        removal_plan = plan.removal_preview() if plan else None
        row = self.plan_steps.item(4, 0)
        step5 = f"05  {STEPS[5]}"
        if removal_plan:
            action = removal_plan["objectAction"]
            step5 += f" · {action} · " if action else " · "
            step5 += removal_plan["说明"]
        row.setText(step5)
        row.setToolTip(step5)
        r = self.engine.record if self.engine else None
        active = r is not None and r.status not in TERMINAL and (not self.engine.real or self._can_live(r.plan.baseline))
        ready_to_accept = bool(active and r.phase == "execute" and r.done(12))
        legacy_review = bool(active and r.status == "reconfirm" and r.condition_review is None)
        self.continue_button.setEnabled(bool(not busy and not operation_reason and active and (ready_to_accept or
            (not r.done(11, phase=r.phase) and (legacy_review or r.phase == "undo"
                or r.status not in {"awaiting_exit", "awaiting_swap", "awaiting_new_disk", "reconfirm", *REMOVE_REVIEW_STATES})))))
        self.continue_button.setText("继续撤销" if r and r.phase == "undo" else
                                    "重新读取验收" if ready_to_accept else
                                    "重新核查并继续" if r and r.status in {"blocked", "read_failed", "failed"} else "继续执行")
        self.pause_button.setEnabled(bool(busy and self.engine and self.pages.currentIndex() == 1))
        self.swap_button.setEnabled(bool(not busy and not operation_reason and active and r.status == "awaiting_swap"))
        self.swap_button.setVisible(bool(active and r.status == "awaiting_swap"))
        self.swap_button.setText("确认现场换盘并读回" if self.engine and self.engine.real else "记录构造现场换盘")
        show_candidate = bool(active and r.done(7) and not r.done(8))
        for widget in (self.new_choices, self.new_summary, self.clear_check, self.nested_check,
                       self.locate_check, self.new_button):
            widget.setVisible(show_candidate)
        self.new_button.setEnabled(bool(not busy and not operation_reason and active and r.done(7) and not r.done(8) and
                                         self.new_choices.currentData() is not None))
        self.undo_button.setEnabled(bool(not busy and not operation_reason and active and r.done(3) and r.phase == "execute"))
        self.exit_button.setEnabled(bool(not busy and not operation_reason and active and r.done(11, phase=r.phase)
            and not r.done(12, phase=r.phase) and (r.phase == "execute" or r.maintenance_owned)))
        reviewable = bool(active and r.status in {"reconfirm", "awaiting_remove_review"})
        self.review_button.setEnabled(bool(not busy and not operation_reason and reviewable))
        self.review_button.setVisible(reviewable)
        self.review_button.setText("确认人工移盘交接" if r and r.status == "awaiting_remove_review" else "核对差异并确认")
        self.review_note.setVisible(reviewable)
        self.review_details.setVisible(bool(active and r.status == "reconfirm" and r.condition_review))
        self.removal_details.setVisible(bool(active and r.status in REMOVE_REVIEW_STATES and r.removal_review))

    def start(self):
        plan = self._plan()
        if not self.start_button.isEnabled() or not plan:
            return
        real = plan.baseline.origin == "live"
        if real and QMessageBox.question(self, "确认真实执行",
                f"{plan.baseline.address} / {plan.baseline.instance_uuid}\n"
                f"{plan.host_id} / {plan.disk_name}\n按已确认方案开始真实执行？") != QMessageBox.StandardButton.Yes:
            return
        reader = self.reader
        def launch(update):
            backend = LiveWriteBackend(self.repository, reader, plan) if real else None
            return Engine.start(self.repository, plan, poll_seconds=2 if real else .2,
                                on_update=update, live_backend=backend)
        self._run(launch, "开始真实执行" if real else "开始离线演练", first=True)

    def _run(self, command, message, *, first=False):
        if self.worker is not None or self._continue_pending:
            return
        if reason := self._operation_block_reason():
            self._message(reason)
            return
        if not first and self.engine and self.engine.real and not self._can_live(self.engine.record.plan.baseline):
            self._message("请明确开启当前记录的真实 vCenter 模式")
            return
        self.pages.setCurrentIndex(1)
        def task(signal):
            if first:
                engine = command(lambda _r: None)
            else:
                engine = self.engine
            engine.on_update = lambda _r: signal(self._execution_info(engine))
            if first:
                # Publish the new engine on the UI thread so the pause button
                # never operates on a previous record.
                return engine
            command(engine)
            return engine
        def done(engine):
            self.engine = engine
            self._show_progress(self._execution_info(engine))
            self.timer.start()
            if first:
                self._continue_pending = True
                QTimer.singleShot(0, self._continue_when_idle)
        self._job(task, done, message=message, operation=True)

    def _continue_when_idle(self):
        if self._closing or not self._continue_pending:
            return
        if self.worker is None:
            self._continue_pending = False
            self.continue_run()
            self._refresh_controls()
            self.activity_changed.emit()
        else:
            QTimer.singleShot(20, self._continue_when_idle)

    def _execution_info(self, engine, snapshot=None, *, unavailable=False):
        r = engine.record
        host = r.plan.target()[0]
        return engine.progress(snapshot, unavailable=unavailable) | {"id": r.id, "message": r.message,
            "target": f"{r.plan.baseline.cluster_name} / {host.name if host else r.plan.host_id} / {r.plan.disk_name}",
            "vcenter": f"{r.plan.baseline.address} / {r.plan.baseline.instance_uuid}",
            "done": [step for step in STEPS if r.done(step, phase=r.phase)],
            "acceptance": r.acceptance, "host_id": r.plan.host_id}

    def _show_progress(self, info):
        if "preflight" in info:
            self._message(info["preflight"])
            return
        self.record_id.setText(info["id"])
        self.run_target.setText((f"真实执行 · vCenter {info['vcenter']} · " if info["real"] else "离线演练 · ") + info["target"])
        states = {"completed": "恢复验收完成", "rolled_back": "撤销完成", "awaiting_exit": "等待单独退出维护",
                  "awaiting_swap": "等待现场换盘", "awaiting_new_disk": "等待新盘核验", "requested_stop": "分段暂停",
                  "reconfirm": "需重新确认", "blocked": "当前受阻", "failed": "执行失败", "paused": "已暂停",
                  "ready": "准备就绪", "running": "进行中", "read_failed": "读取失败", "uncertain": "等待现场确认",
                  "awaiting_remove_review": "等待人工移盘复核", "removal_handoff": "已记录人工移盘交接"}
        step = info["step"]
        self.run_status.setText(f"{states.get(info['status'], info['status'])} · 第 {step} 步 {STEPS[step]}\n{info['message']}".rstrip())
        if info["removal_action"]:
            self.run_status.setText(self.run_status.text() + "\n" + info["removal_action"])
        if info["status"] in {"blocked", "failed", "read_failed", "uncertain"}:
            self.run_status.setText(self.run_status.text() + "\n" + info["actions"])
        sync = info["sync"]
        known = sync and sync["objects"] is not None and sync["bytes"] is not None
        value = f"{sync['objects']} 个对象 / {size(sync['bytes'])}" if known else "未读到"
        maintenance = {True: "维护中", False: "未处于维护", None: "维护状态未读到"}[info["maintenance"]]
        if info["maintenance"] is True:
            mode = MODES.get(info["maintenance_mode"], info["maintenance_mode"] or "未读到")
            source = info["maintenance_mode_source"]
            maintenance += f" · 迁移方式 {mode}" + (f"（{source}）" if source else "")
        self.metrics.setText(f"{maintenance} · 本次已用 {info['elapsed_seconds']} 秒 · 待同步 {value}")
        self.review_details.setText(info["condition_review"])
        self.removal_details.setPlainText(info["removal_review"])
        if info["real"] and info["read_at"]:
            self.metrics.setToolTip("现场读取时间 " + info["read_at"])
        if info["task_id"]:
            progress = info["task_progress"]
            self.metrics.setText(self.metrics.text() + f" · Task {info['task_id']} · " +
                                 (f"{progress}%" if progress is not None else "进度未读到"))
        repair = info["repair"]
        self.repair_timer.setText(
            f"对象修复延迟剩余 {repair['remaining_seconds']} 秒 · 维护已过 {repair['elapsed_seconds']} 秒"
            + (" · vSAN 可能已开始重建" if repair["rebuild_possible"] else "")
            + (" · 本次观察有重新同步" if repair["rebuild_observed"] else " · 本次未观察到重新同步") if repair else "")
        for row, number in enumerate(STEPS):
            value = "读回完成" if number in info["done"] else states.get(info["status"], "当前") if number == step else "待执行"
            self.step_table.item(row, 1).setText(value)
        visible = {True: "仍可见", False: "已不在现场盘点", None: "未读到"}[info["old_present"]]
        candidates = info["candidates"]
        count = "未读到" if candidates is None else f"{len(candidates)} 块"
        self.inventory_state.setText(f"旧盘 {visible} · 新出现设备 {count}"
                                     + (" · 检测到另一主机的设备" if any(d["host_id"] != info["host_id"] for d in candidates or []) else ""))
        accepted = info["acceptance"]
        self.acceptance.setText(
            f"原组 {accepted['原组']}\n容量 {size(accepted['原组容量字节'])} → {size(accepted['改后组容量字节'])}\n"
            f"成员 {'、'.join(accepted['当前成员'])}\n健康 {accepted['健康']} · 同步对象 {accepted['同步对象']}"
            if accepted else "")
        if candidates != self._shown_candidates:
            self._shown_candidates = candidates
            self.new_choices.blockSignals(True)
            self.new_choices.clear()
            self.new_choices.addItem("按设备标识和序列号选择", None)
            for item in candidates or []:
                if item["host_id"] == info["host_id"]:
                    self.new_choices.addItem(f"{item['name']}  /  {item['serial']}", item)
            self.new_choices.blockSignals(False)
            self._select_new_info()
        self._refresh_controls()

    def _select_new_info(self):
        item = self.new_choices.currentData()
        parts = item.get("partitions") if item else None
        summary = (f"{size(item['capacity'])} · {item['media'] or '介质未读到'} · {item['slot'] or '盘位未读到'}\n"
                   f"资格 {item['qualification'] or '未读到'}\n" if item else "")
        if parts and item.get("partition_format"):
            summary += f"分区表 {item['partition_format']}\n"
        self.new_summary.setText(summary + ("分区未读到" if parts is None else
            "分区 " + ("、".join(f"#{p['number']} {p['kind']} · 扇区 {p['start_sector']}–{p['end_sector']}" for p in parts) or "无")))
        self.clear_check.setEnabled(bool(parts))
        self.clear_check.setChecked(False)
        self.nested_check.setChecked(False)
        self.locate_check.setChecked(False)
        self._refresh_controls()

    def continue_run(self):
        if not self.engine or self.worker is not None:
            return
        approval = self._approval()
        if self.engine.record.phase == "undo":
            self._run(lambda engine: engine.undo(approval), "继续撤销并读回")
        else:
            message = "继续真实执行并读回" if self.engine.real else "继续离线演练"
            self._run(lambda engine: engine.execute(), message)

    def pause_run(self):
        if self.engine and self.worker:
            self.engine.request_pause()

    def confirm_swap(self):
        approval = self._approval()
        def act(engine):
            if engine.confirm_swap(approval).status == "ready":
                engine.execute()
        self._run(act, "保存人工换盘并重新观察")

    def confirm_new(self):
        item = self.new_choices.currentData()
        if item:
            approval = self._approval()
            flags = {"clear": self.clear_check.isChecked(), "nested": self.nested_check.isChecked(), "locate": self.locate_check.isChecked()}
            def act(engine):
                r = engine.confirm_new(item["name"], approval, reviewed=item["reviewed"], **flags)
                if r.status == "ready":
                    engine.execute()
            self._run(act, "保存核验并继续新盘检查")

    def reconfirm(self):
        r = self.engine.record
        handing_off = r.status == "awaiting_remove_review"
        review = "已核对上方目标盘对象和组件读回，确认交接人工处理？" if handing_off else (
            self.review_details.text() or "本次批准值与读回差异待核对")
        approval = self._approval()
        approval.note = self.review_note.text().strip() or approval.note
        question = f"{r.message}\n{review}\n{approval.party} {approval.by or '未填写'}"
        if QMessageBox.question(self, "重新确认", question) == QMessageBox.StandardButton.Yes:
            self._run(lambda engine: engine.reconfirm(approval), "重新读取迁移条件")

    def undo_run(self):
        title = "确认真实撤销" if self.engine and self.engine.real else "确认模拟撤销"
        if self.engine and QMessageBox.question(self, title, self.engine.undo_summary()) == QMessageBox.StandardButton.Yes:
            approval = self._approval()
            self._run(lambda engine: engine.undo(approval), "核查并撤销")

    def exit_run(self):
        mode = "真实" if self.engine and self.engine.real else "模拟"
        if QMessageBox.question(self, "退出维护模式", f"确认对记录中的目标主机{mode}退出维护模式？") == QMessageBox.StandardButton.Yes:
            approval = self._approval()
            self._run(lambda engine: engine.exit_maintenance(approval), "单独退出维护并读取验收结果")

    def load_record(self):
        record_id = self.record_id.text().strip()
        try:
            record = self.repository.load_run(record_id)
            backend = None
            if record.plan.baseline.origin == "live":
                if not self._can_live(record.plan.baseline):
                    raise PermissionError("请连接同一 vCenter 和集群并明确开启真实模式")
                backend = LiveWriteBackend(self.repository, self.reader, record.plan)
            self.engine = Engine.load(self.repository, record_id, live_backend=backend, poll_seconds=2 if backend else .2)
            self._show_progress(self._execution_info(self.engine))
            self.timer.start()
        except (ValueError, OSError) as exc:
            self._message(str(exc))

    def _monitor(self):
        if not self._closing and self.engine and not self.worker and not self._continue_pending:
            snapshot = None
            if self.engine.record.status in {"awaiting_swap", "awaiting_new_disk"}:
                if self.engine.real:
                    engine = self.engine
                    if self._can_live(engine.record.plan.baseline):
                        def observe(signal):
                            engine.on_update = lambda _r: signal(self._execution_info(engine))
                            return engine.observe_waiting()

                        def unobserved(message):
                            self._show_progress(self._execution_info(engine, unavailable=True))
                            self._message("本次现场读取失败 · " + message)
                        self._job(observe,
                                  lambda snap: self._show_progress(self._execution_info(engine, snap)),
                                  message="正在读取换盘现场", failure=unobserved)
                    return
                try:
                    snapshot = self.engine.backend.read()
                except (TimeoutError, OSError):
                    self._message("本次盘点未取得，请重新读取")
                    return
            info = self._execution_info(self.engine, snapshot)
            self._show_progress(info)

    def sync_theme(self):
        self.style().unpolish(self)
        self.style().polish(self)
        self.update()

    def operation_active(self):
        return self._operation_job or self._continue_pending

    def _operation_block_reason(self):
        if self._closing:
            return "软件正在退出。"
        return self._operation_guard() if self._operation_guard else ""

    def refresh_operation_controls(self):
        self._refresh_controls()

    def active_workers(self):
        return [] if self.worker is None else [self.worker]

    def begin_shutdown(self):
        self._closing = True
        self._continue_pending = False
        self.timer.stop()
        self.pause_run()
        self._pause_estimates()

    def release_session(self):
        self.timer.stop()
        self._continue_pending = False
        self.password.clear()
        self.reader = None
        self.engine = None

    def prepare_close(self):
        if self.worker is not None:
            self.pause_run()
            self._pause_estimates()
            self._message("等本次读取或暂停保存完成后关闭")
            return False
        self.release_session()
        return True


def create_panel(parent=None, **options):
    return DiskMaintenancePanel(parent, **options)


class DiskMaintenanceWindow(QMainWindow):
    def __init__(self, **options):
        super().__init__()
        self.panel = create_panel(**options)
        self.setCentralWidget(self.panel)
        self.setWindowTitle("VStackLens · 磁盘维护")
        self.resize(1707, 960)

    def closeEvent(self, event):
        if self.panel.prepare_close():
            super().closeEvent(event)
        else:
            event.ignore()
