"""Best practice desktop view. Its service and persisted payload are separate from KB inspection."""
from datetime import datetime
import json
from pathlib import Path

from PySide6.QtCore import QSettings, QSize, QSignalBlocker, QThread, Qt, Signal
from PySide6.QtWidgets import (
    QBoxLayout, QListWidget, QListWidgetItem, QCheckBox, QFrame, QDialog, QGridLayout, QHBoxLayout, QHeaderView, QLineEdit,
    QProgressBar, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
)

from vstacklens.application.connection_probe import redact_sensitive
from vstacklens.desktop.home_page import row, table_for
from vstacklens.desktop.november_inspection import TaskBanner, _field
from vstacklens.desktop.november_reads import start_read
from vstacklens.desktop.ui_components import Card, action, label
from vstacklens.desktop.widgets import NoWheelComboBox, risk_badge, status_badge


FAULT_INSPECTION = "故障隐患巡检"
BEST_PRACTICE = "最佳实践巡检"
MODE_NAMES = (FAULT_INSPECTION, BEST_PRACTICE)
MODE_DESCRIPTIONS = (
    "读取事件、日志与告警，找出已发生的故障与隐患。",
    "对照 VMware 官方最佳实践，检查网络、主机、集群、存储、虚拟机、vCenter、vSAN 配置是否合规。",
)
CATEGORIES = (
    ("network", "网络"), ("host", "主机"), ("cluster", "集群"), ("storage", "存储"),
    ("vm", "虚拟机"), ("vcenter", "vCenter"), ("vsan", "vSAN"), ("hardening", "安全加固（参考）"),
)
LEVELS = ("P1", "P2", "P3")
CHECK_STATES = {
    "failed": ("不符合", "failed"), "passed": ("符合", "success"),
    "not_applicable": ("不适用", "unknown"), "unavailable": ("需人工核对", "warning"),
}
RUN_STATES = {
    "completed": ("完成", "success"), "partial": ("部分完成", "P2"),
    "failed": ("失败", "P1"), "cancelled": ("已取消", "border_strong"),
}
REPORT_FORMATS = ("HTML", "Word")


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _number(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _count(value):
    number = _number(value)
    return "—" if number is None else str(number)


def _json_mapping(path):
    try:
        return _mapping(json.loads(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError, TypeError):
        return {}


def _payload(path):
    data = _json_mapping(path) if path else {}
    return data if data.get("schema_version") == "bp-1" else {}


def _report_files(paths, folder):
    if folder is None:
        return {}
    result = {}
    for key in REPORT_FORMATS:
        value = _mapping(paths).get(key)
        if not isinstance(value, (str, Path)) or not value:
            continue
        path = Path(value)
        candidate = (path if path.is_absolute() else folder / path).resolve()
        if candidate.is_relative_to(folder) and candidate.is_file():
            result[key] = candidate
    return result


def _latest_result(root, env_id):
    base = (root / "bestpractice" / env_id).resolve()
    if not base.is_relative_to(root) or not base.is_dir():
        return None

    def collected(record):
        payload, _, _, _, folder = record
        try:
            modified = folder.stat().st_mtime
        except OSError:
            modified = float('-inf')
        try:
            stamp = datetime.fromisoformat(_mapping(payload.get("meta")).get("collected_at", "") or "")
            return stamp.timestamp(), modified
        except (TypeError, ValueError, OSError, OverflowError):
            return float("-inf"), modified

    records = []
    for path in base.glob("*/bestpractice_result.json"):
        try:
            folder = path.parent.resolve()
            if not folder.is_relative_to(base) or not path.resolve().is_relative_to(folder):
                continue
            payload = _payload(path)
            if not payload:
                continue
            manifest = _json_mapping(folder / "desktop-task.json")
            owner = manifest.get("environment_id")
            if owner and owner != env_id:
                continue
            status = manifest.get("run_status") or manifest.get("status")
            status = {"完成": "completed", "部分完成": "partial", "失败": "failed", "已取消": "cancelled"}.get(status, status)
            if status not in RUN_STATES:
                status = "partial" if payload.get("collection_notes") else "completed"
            files = _report_files(manifest.get("formats"), folder)
            records.append((payload, files, status, manifest.get("message_zh") or "最近一次已保存的巡检结果", folder))
        except (OSError, RuntimeError):
            continue
    return max(records, key=collected, default=None)


class BestPracticeWorker(QThread):
    progress = Signal(int, str)
    result_ready = Signal(object)
    failed = Signal(str)

    def __init__(self, env_id, database, report_root, password, parent):
        super().__init__(parent)
        self.env_id = env_id
        self.database = database
        self.report_root = report_root
        self._password = password

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        password, self._password = self._password, None
        try:
            from vstacklens.application.bestpractice import BestPracticeRequest, run_bestpractice

            request = BestPracticeRequest(env_id=self.env_id, db_path=self.database,
                                          report_root=self.report_root, password=password)

            def progress(percent, step):
                self.progress.emit(percent, redact_sensitive(str(step), password or ""))

            outcome = run_bestpractice(request, progress=progress, cancel=self.isInterruptionRequested)
            path = Path(outcome.result_path).resolve() if outcome.result_path else None
            base = (self.report_root / "bestpractice" / self.env_id).resolve()
            folder = path.parent if path and base.is_relative_to(self.report_root) and path.is_relative_to(base) else None
            data = _payload(path) if folder else {}
            if not data and _mapping(outcome.counts):
                data = {"summary": outcome.counts}
            self.result_ready.emit((data, _report_files(outcome.report_paths, folder), outcome.status,
                                    redact_sensitive(outcome.message_zh or "", password or ""), folder))
        except ModuleNotFoundError as exc:
            message = ("当前版本缺少最佳实践巡检组件。" if exc.name == "vstacklens.application.bestpractice"
                       else "最佳实践巡检未能完成，请核对本地组件与巡检环境。")
            self.failed.emit(message)
        except Exception:
            self.failed.emit("最佳实践巡检未能完成，请核对连接资料与巡检环境。")


class BestPracticePanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        self.context = None
        self.needs_password = False
        self.result = None
        self._ticket = 0
        self.settings = QSettings(str(Path(window.service.config_path).with_name("desktop-ui.ini")), QSettings.IniFormat)
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        config_group = QBoxLayout(QBoxLayout.LeftToRight)
        config_group.setSpacing(14)
        self.config_group = config_group
        self.config_widget = QWidget()
        self.config_widget.setObjectName("plainSurface")
        self.config_widget.setLayout(config_group)
        config_group.setContentsMargins(0,0,0,0)
        target = Card()
        summary = Card("本次巡检")
        summary.box.addWidget(label("类型    " + BEST_PRACTICE))
        summary.box.addWidget(label("范围    vCenter"))
        summary.box.addWidget(label("格式    Word · HTML"))
        config_group.addWidget(target, 2)
        config_group.addWidget(summary, 1, alignment=Qt.AlignTop)
        self.environment = NoWheelComboBox()
        self.address = label("—")
        self.account = label("请选择环境", "muted")
        self.account.setWordWrap(True)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.setPlaceholderText("仅本次巡检使用")
        self.password_field = _field("vCenter 临时密码", self.password)
        fields = QGridLayout()
        fields.addWidget(_field("环境", self.environment), 0, 0)
        fields.addWidget(_field("vCenter 地址", self.address), 0, 1)
        fields.addWidget(self.account, 1, 0, 1, 2)
        fields.addWidget(self.password_field, 2, 0, 1, 2)
        fields.setColumnStretch(0, 1)
        fields.setColumnStretch(1, 1)
        target.box.addLayout(fields)
        self.start_button = action("开始" + BEST_PRACTICE, self.start, primary=True)
        self.start_button.setFixedHeight(44)
        summary.box.addWidget(self.start_button)
        self.stop_button = action("停止", self.stop)
        self.running_card = Card("正在巡检")
        self.running_card.header.addWidget(self.stop_button)
        self.running_meta = label("", "muted")
        self.running_card.box.addWidget(self.running_meta)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.step = label("")
        self.step.setWordWrap(True)
        self.running_card.box.addWidget(self.step)
        self.running_card.box.addWidget(self.progress)
        self.progress.hide()
        self.step.hide()
        box.addWidget(self.config_widget)
        box.addWidget(self.running_card)
        self.running_card.hide()
        self.banner = TaskBanner()
        self.banner.message.setWordWrap(True)
        self.banner.hide()
        box.addWidget(self.banner)

        self.results = Card("巡检结果")
        self.results.header.addWidget(action("再巡检一次", self.show_form))
        metrics = QHBoxLayout()
        self.metrics = {}
        self.failure_levels = {}
        for key, title in (("checked", "已判定"), ("failed", "不符合"), ("passed", "符合"),
                           ("unavailable", "需人工核对"), ("not_applicable", "不适用")):
            tile = QVBoxLayout()
            tile.setAlignment(Qt.AlignTop)
            number = label("—", "stat")
            if key in LEVELS:
                number.setProperty("foreground", key)
            self.metrics[key] = number
            tile.addWidget(number)
            tile.addWidget(label(title, "muted"))
            if key == "failed":
                from vstacklens.desktop.inspection_v5 import pill
                levels = QHBoxLayout()
                for severity in LEVELS:
                    chip = pill("", "neutral")
                    self.failure_levels[severity] = chip
                    levels.addWidget(chip)
                levels.addStretch()
                tile.addLayout(levels)
            metrics.addLayout(tile, 1)
        self.results.box.addLayout(metrics)
        from vstacklens.desktop.inspection_v5 import pill
        self.category_list = QListWidget()
        self.category_list.setObjectName("practiceCategories")
        self.category_list.setMinimumWidth(190)
        self.category_list.setMaximumWidth(250)
        self.category_totals = {}
        self.category_chips = {}
        for key, name in CATEGORIES:
            entry = QListWidgetItem(name)
            entry.setData(Qt.UserRole, key)
            self.category_list.addItem(entry)
            entry.setSizeHint(QSize(0, 44))
            visual = QFrame()
            visual.setObjectName("practiceCategoryRow")
            visual.setAttribute(Qt.WA_TransparentForMouseEvents)
            line = QHBoxLayout(visual)
            line.setContentsMargins(12, 0, 12, 0)
            line.addWidget(label(name), 1)
            chip = pill("—")
            line.addWidget(chip, alignment=Qt.AlignVCenter)
            self.category_list.setItemWidget(entry, visual)
            self.category_totals[key] = entry
            self.category_chips[key] = chip
        self.report_buttons = {}
        for name, title in (("HTML", "打开 HTML 报告"), ("Word", "打开 Word 报告"), ("folder", "打开所在文件夹")):
            control = action(title, lambda _checked=False, kind=name: self.open_report(kind))
            self.report_buttons[name] = control
        for control in self.report_buttons.values():
            self.results.header.addWidget(control)
        toolbar = QHBoxLayout()
        toolbar.addWidget(label("检查项", "card"))
        toolbar.addStretch()
        self.show_all = QCheckBox("查看全部")
        toolbar.addWidget(self.show_all)
        self.results.box.addLayout(toolbar)
        self.table = QTreeWidget()
        self.table.setHeaderLabels(["检查项", "等级", "处理建议", "不符合 / 检查对象"])
        self.table.header().setMinimumSectionSize(76)
        self.table.header().setStretchLastSection(False)
        self.table.header().setSectionResizeMode(0, QHeaderView.Stretch)
        for column in (1, 3):
            self.table.header().setSectionResizeMode(column, QHeaderView.ResizeToContents)
        self.table.header().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setMinimumHeight(240)
        details = QHBoxLayout()
        details.addWidget(self.category_list)
        details.addWidget(self.table, 1)
        self.results.box.addLayout(details)
        self.category_list.setCurrentRow(0)
        self.empty = label("当前筛选下没有检查项", "muted")
        self.results.box.addWidget(self.empty)
        self.results.hide()
        box.addWidget(self.results)
        self.environment.currentIndexChanged.connect(self._select_environment)
        self.password.textChanged.connect(self.update_controls)
        self.show_all.toggled.connect(self._fill_table)
        self.table.itemActivated.connect(self._details)
        self.category_list.currentItemChanged.connect(self._category_selected)
        self._category_selected(self.category_list.currentItem(), None)
        self.update_controls()

    def showEvent(self, event):
        super().showEvent(event)
        if self.window.__dict__.get("_bp_worker") is None:
            if self.result is not None:
                self.show_form()
            self.sync_environment(reload=True)

    def show_form(self):
        self.results.hide()
        self.banner.hide()
        self.config_widget.show()
        if hasattr(self.window, "_v5_recent"):
            self.window._v5_sync_workspace()

    def _select_environment(self):
        env_id = self.environment.currentData()
        index = self.window.deep_environment.findData(env_id)
        if env_id and index >= 0:
            self.window.deep_environment.setCurrentIndex(index)
        self.sync_environment()

    def sync_environment(self, *, reload=False):
        window = self.window
        if window.__dict__.get("_bp_worker") is not None:
            return
        deep = window.deep_environment
        selected = deep.currentData()
        choices = [(deep.itemText(i), deep.itemData(i)) for i in range(deep.count())]
        if not choices:
            choices = [("请选择环境", None)]
        current = [(self.environment.itemText(i), self.environment.itemData(i))
                   for i in range(self.environment.count())]
        with QSignalBlocker(self.environment):
            if choices != current:
                self.environment.clear()
                for text, env_id in choices:
                    self.environment.addItem(text, env_id)
            self.environment.setCurrentIndex(max(0, self.environment.findData(selected)))
        env = self._environment()
        key = (window._db_path().resolve(), env.environment_id, getattr(window, "_database_epoch", 0)) if env else None
        previous = (self.context[0], self.context[1], self.context[3]) if self.context else None
        self.address.setText(env.address if env else "—")
        if key != previous:
            self._ticket += 1
            self.context = None
            self.password.clear()
            self.needs_password = False
            self.result = None
            self.results.hide()
            self.banner.hide()
        if key is not None and self.isVisible() and (reload or key != previous):
            config = window.service.load_config()
            self.context = (key[0], key[1], Path(config.report_output_dir).expanduser().resolve(), key[2])
            self._load_latest(show=False)
        self.update_controls()

    def _load_latest(self, *, show=True):
        if self.context is None:
            return
        self._ticket += 1
        ticket, context = self._ticket, self.context

        def loaded(result):
            if show and ticket == self._ticket and result is not None:
                if not self.needs_password:
                    self._render(result)

        start_read(self.window, lambda: _latest_result(context[2], context[1]), loaded, lambda _: None)

    def open_saved_result(self, manifest):
        if self.context is None:
            self.sync_environment()
        if self.context is None or not manifest:
            return
        database, env_id, root, epoch = self.context
        folder = Path(manifest).parent.resolve()
        origin = (root / "bestpractice" / env_id).resolve()
        if not folder.is_relative_to(origin):
            return
        self._ticket += 1
        ticket = self._ticket

        def reader():
            data = _json_mapping(manifest)
            payload = _payload(folder / "bestpractice_result.json")
            if not payload or data.get("environment_id") != env_id:
                return None
            files = _report_files(data.get("formats"), folder)
            status = data.get("run_status") or "completed"
            return payload, files, status, data.get("message_zh", ""), folder

        def loaded(result):
            if result is not None and ticket == self._ticket:
                self._render(result)

        start_read(self.window, reader, loaded, lambda _: None)

    def _environment(self):
        env_id = self.environment.currentData()
        return next((env for env in getattr(self.window, "_environment_archives", ())
                     if env.environment_id == env_id), None)

    def update_controls(self, *_args):
        window = self.window
        env = self._environment()
        running = window.__dict__.get("_bp_worker") is not None
        username = getattr(env, "username", "") or ""
        enabled = env is not None and env.enabled and bool(username.strip())
        selected = getattr(window, "_environment_id", None)
        if env is not None and selected is not None and env.environment_id != selected:
            enabled = False
        workbench_db = getattr(window, "_workbench_db", None)
        if workbench_db is not None and workbench_db != window._db_path().resolve():
            enabled = False
        if env is None:
            text = "请选择环境"
        elif not env.enabled:
            text = "该环境档案已停用"
        elif not username.strip():
            text = "请先在环境档案中填写 vCenter 用户名"
        elif self.needs_password:
            text = f"账号 {username} 需要临时密码"
        else:
            text = f"档案账号 {username} · 启动时检查凭据"
        self.account.setText(text)
        self.password_field.setVisible(env is not None and (self.needs_password or not username.strip()) and not running)
        self.password.setEnabled(enabled)
        self.start_button.setEnabled(enabled and not window._inspection_is_running()
                                     and not window._batch_closing
                                     and (not self.needs_password or bool(self.password.text())))
        self.environment.setEnabled(not running)
        self.stop_button.setVisible(running)

    def start(self):
        self.update_controls()
        if not self.start_button.isEnabled():
            return
        window = self.window
        env = self._environment()
        config = window.service.load_config()
        database = window._db_path().resolve()
        root = Path(config.report_output_dir).expanduser().resolve()
        self.context = (database, env.environment_id, root, getattr(window, "_database_epoch", 0))
        self._ticket += 1
        password = self.password.text() if self.needs_password else None
        self.password.clear()
        self.results.hide()
        self.banner.hide()
        self.config_widget.hide()
        self.running_card.title.setText("正在巡检 · " + env.name)
        self.running_meta.setText(f"{env.address} · vCenter · 只读采集，不会修改环境")
        self.running_card.show()
        self.progress.setValue(0)
        self.progress.show()
        self.step.setText(f"正在准备连接 {env.address}")
        self.step.show()
        worker = BestPracticeWorker(env.environment_id, database, root, password, window)
        window._bp_worker = worker
        self._pending_result = None
        worker.progress.connect(self._progress)
        worker.result_ready.connect(self._received)
        worker.failed.connect(self._failed)
        worker.finished.connect(self._finished)
        self.stop_button.setEnabled(True)
        self.update_controls()
        window._nov_standard_form_changed()
        window._deep_summary_changed()
        window._update_global_run_chip()
        worker.start()

    def stop(self):
        worker = self.window.__dict__.get("_bp_worker")
        if worker is not None:
            worker.request_cancel()
            self.stop_button.setEnabled(False)
            self.step.setText("正在停止巡检，等待当前读取结束")

    def _progress(self, percent, step):
        if self.stop_button.isEnabled():
            self.progress.setValue(max(0, min(100, percent)))
            self.step.setText(step)
            if hasattr(self.window, "_v5_recent"):
                self.window._v5_sync_workspace()

    def _received(self, result):
        self._pending_result = result

    def _failed(self, message):
        self._received(({}, {}, "failed", message, None))

    def _finished(self):
        window = self.window
        worker = window._bp_worker
        window._bp_worker = None
        worker.deleteLater()
        self.progress.hide()
        self.step.hide()
        self.running_card.hide()
        self.config_widget.show()
        if window._batch_closing:
            return
        current = (window._db_path().resolve() == worker.database
                   and getattr(window, "_database_epoch", 0) == self.context[3]
                   and window._environment_id in (None, worker.env_id))
        if current and self._pending_result is not None:
            if self._pending_result[2] == "needs_credentials":
                self.needs_password = True
                self._notice("需要临时密码", self._pending_result[3] or "输入密码后重新开始巡检。", "P2")
            else:
                self.needs_password = False
                self._render(self._pending_result)
        elif not current:
            self.context = None
            self.sync_environment()
        self._pending_result = None
        self.update_controls()
        if self.needs_password and self.password.isVisible():
            self.password.setFocus()
        window._nov_standard_form_changed()
        window._deep_summary_changed()
        window._update_global_run_chip()
        window._refresh_all_data()

    def _notice(self, title, message, role):
        self.banner.role = role
        self.banner.title.setText(title)
        self.banner.message.setText(message)
        self.banner.show()
        self.banner.update()

    def _render(self, result):
        data, reports, status, message, folder = result
        self.result = result
        title, role = RUN_STATES.get(status, RUN_STATES["failed"])
        self._notice(BEST_PRACTICE + " · " + title, message, role)
        has_result = bool(data or reports or folder)
        self.results.setVisible(has_result)
        self.config_widget.setVisible(not has_result)
        summary = _mapping(data.get("summary"))
        failures = _number(summary.get("failed"))
        passed = _number(summary.get("passed"))
        total = passed + failures if passed is not None and failures is not None else 0
        self.metrics["checked"].setText(_count(total if passed is not None and failures is not None else None))
        for key in ("failed", "passed", "unavailable", "not_applicable"):
            self.metrics[key].setText(_count(summary.get(key)))
        by_category = _mapping(summary.get("by_category"))
        from vstacklens.desktop.inspection_v5 import change_pill
        for severity, chip in self.failure_levels.items():
            count = _mapping(summary.get("by_level")).get(severity)
            chip.setVisible(count is not None)
            change_pill(chip, f"{severity} {count}", severity if count else "neutral")
        for key, target in self.category_totals.items():
            totals = _mapping(by_category.get(key))
            failed, unknown = totals.get("failed"), totals.get("unavailable")
            caption = f"{failed} 项不符合" if failed else f"{unknown} 项人工核对" if unknown else (
                "全部符合" if totals.get("checked") and failed == 0 else "—")
            target.setText(dict(CATEGORIES)[key] + "　" + caption)
            change_pill(self.category_chips[key], caption, "P2" if failed or unknown else "success" if caption == "全部符合" else "neutral")
            target.setToolTip(f"检查 {_count(totals.get('checked'))} · 不符合 {_count(failed)} · 需人工核对 {_count(unknown)}")
        for key, control in self.report_buttons.items():
            available = bool(folder and folder.is_dir()) if key == "folder" else key in reports
            control.setEnabled(available)
            control.setVisible(available)
        self._fill_table()
        if hasattr(self.window, "_v5_recent"):
            self.window._v5_sync_workspace()

    def _category_selected(self, current, previous):
        for item, selected in ((previous, False), (current, True)):
            if item is not None:
                widget = self.category_list.itemWidget(item)
                if widget is not None:
                    widget.setProperty("selected", selected)
                    widget.style().unpolish(widget)
                    widget.style().polish(widget)
        self._fill_table()

    def _fill_table(self, *_args):
        self.table.clear()
        data = self.result[0] if self.result else {}
        categories = {_mapping(item).get("key"): _mapping(item) for item in data.get("categories") or []}
        selected = self.category_list.currentItem()
        category_key = selected.data(Qt.UserRole) if selected else None
        for key, name in CATEGORIES:
            if key != category_key:
                continue
            rows = [item for item in categories.get(key, {}).get("items") or []
                    if isinstance(item, dict) and (self.show_all.isChecked() or item.get("status") == "failed")]
            if not rows:
                continue
            group = QTreeWidgetItem(self.table, [name])
            group.setSizeHint(0, QSize(0, 26))
            for item in rows:
                state = item.get("status")
                caption, style = CHECK_STATES.get(state, CHECK_STATES["unavailable"])
                level = item.get("level") if state == "failed" else None
                severity = level if level in LEVELS else "—"
                count = f"{_count(item.get('failed_count'))} / {_count(item.get('checked_count'))}"
                advice = item.get("advice_zh") or caption
                advice = advice.splitlines()[0]
                entry = QTreeWidgetItem(group, [item.get("title_zh") or "未命名检查项",
                    "" if severity in LEVELS else severity, advice, count])
                entry.setSizeHint(0, QSize(0, 30))
                entry.setData(1, Qt.AccessibleTextRole, severity)
                entry.setData(2, Qt.AccessibleTextRole, caption)
                entry.setData(0, Qt.UserRole, item)
                entry.setToolTip(0, entry.text(0))
                if severity in LEVELS:
                    self.table.setItemWidget(entry, 1, risk_badge(severity))
                entry.setToolTip(2, caption + " · " + advice)
            group.setExpanded(True)
        self.empty.setVisible(self.table.topLevelItemCount() == 0)

    def _details(self, entry, _column):
        item = entry.data(0, Qt.UserRole)
        if not item:
            return
        dialog = QDialog(self)
        dialog.setWindowTitle(item.get("title_zh") or "检查项详情")
        dialog.resize(800, 550)
        box = QVBoxLayout(dialog)
        description = QTextBrowser()
        sections = [
            ("检查内容", item.get("check_zh")), ("最佳实践要求", item.get("expected_zh")),
            ("影响", item.get("impact_zh")), ("整改建议", item.get("advice_zh")),
            ("操作步骤", "\n".join(str(step) for step in item.get("steps_zh") or [])),
        ]
        description.setPlainText("\n\n".join(f"{title}\n{value}" for title, value in sections if value))
        box.addWidget(description)
        table = table_for(self.window, ["对象", "路径", "现状", "说明"])
        table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        for obj in item.get("objects") or []:
            obj = _mapping(obj)
            observed = obj.get("observed")
            if isinstance(observed, (dict, list)):
                observed = json.dumps(observed, ensure_ascii=False)
            row(table, [obj.get("object_name"), obj.get("object_path"), observed, obj.get("detail_zh")])
        box.addWidget(table, 1)
        box.addWidget(action("关闭", dialog.accept), alignment=Qt.AlignRight)
        dialog.exec()
        dialog.deleteLater()

    def open_report(self, kind):
        if self.result is not None:
            path = self.result[4] if kind == "folder" else self.result[1].get(kind)
            if path and path.exists():
                self.window._open_path_safe(path)
