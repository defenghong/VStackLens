"""Deep desktop UI: fixed task identity, optional host credentials, real stages."""
from vstacklens.desktop.field_scope import database_view
from pathlib import Path
import math
from collections import Counter
from PySide6.QtCore import QThread,Signal,Qt,QSignalBlocker
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QBoxLayout,QGridLayout,QLineEdit,QCheckBox,QProgressBar,QHeaderView
from vstacklens.desktop.ui_components import Card,action,label
from vstacklens.desktop.widgets import NoWheelComboBox,status_badge
from vstacklens.desktop.home_page import clear,row,table_for
from vstacklens.desktop.november_inspection import _field,_kv,InspectionSteps,TaskBanner
from vstacklens.desktop.presentation import local_time
from vstacklens.application.deep_desktop import DeepDesktopRequest,DeepDesktopCancelled,collect_structured
from vstacklens.application.connection_probe import redact_sensitive
from vstacklens.deep.connection import VCenterConnectionInfo,EsxiHostConnectionInfo
from vstacklens.deep.desktop_accounts import account_key, credential_fingerprint, resolve_accounts, load_collection_tuning
from vstacklens.deep.esxi_sessions import preflight_hosts
from vstacklens.deep.collection_progress import estimate_collection
from vstacklens.deep.redaction import literal_passwords, scrub_credentials


class DeepDesktopWorker(QThread):
    phase = Signal(str)
    collection_progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, request, parent=None):
        super().__init__(parent)
        self.request = request
        self._ui_database_path = Path(request.db_path).resolve()

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        request = self.request
        secrets = [request.connection.password, *(connection.password for connection in request.host_connections)]
        try:
            self.completed.emit(collect_structured(
                request, cancel_requested=self.isInterruptionRequested, progress=self.phase.emit,
                collection_progress=self.collection_progress.emit,
            ))
        except DeepDesktopCancelled:
            self.cancelled.emit()
        except Exception as exc:
            self.failed.emit(scrub_credentials(redact_sensitive(str(exc), *literal_passwords(secrets)), secrets))
        finally:
            request.connection.username = request.connection.password = ''
            for connection in request.host_connections:
                connection.username = connection.password = ''
            request.host_connections.clear()
            secrets.clear()
            self.request = None


class DeepPreflightWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, hosts, credentials, concurrency, parent=None):
        super().__init__(parent)
        self.hosts, self.credentials, self.concurrency = hosts, credentials, concurrency

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        try:
            self.completed.emit(preflight_hosts(
                self.hosts, self.credentials, max_workers=self.concurrency,
                cancelled=self.isInterruptionRequested, progress=self.progress.emit,
            ))
        except Exception:
            self.failed.emit('连接预检未完成，请核对账号或重新测试。')
        finally:
            for connection in self.credentials:
                connection.username = connection.password = ''
            self.credentials.clear()
            self.hosts = []


class NovemberDeepMixin:
    def _start_batch(self):
        if self._deep_worker is not None or self.__dict__.get('_bp_worker') is not None:
            self.batch_error.setText('深度巡检正在运行');return
        return super()._start_batch()
    def _new_deep_page(self):
        self._deep_worker = None
        self._deep_base = {}
        self._deep_identity = None
        self._deep_host_fields = []
        self._deep_host_overrides = {}
        self._deep_account_cache = {}
        self._deep_precheck_worker = None
        self._deep_test_fingerprints = {}
        self._deep_start_after_test = False
        self._deep_progress_rows = {}
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        self._deep_banner = TaskBanner()
        self._deep_banner.hide()
        box.addWidget(self._deep_banner)
        body = QWidget()
        self._deep_columns = QBoxLayout(QBoxLayout.LeftToRight, body)
        self._deep_columns.setContentsMargins(0, 0, 0, 0)
        self._deep_columns.setSpacing(12)
        left = QWidget()
        lv = QVBoxLayout(left)
        lv.setContentsMargins(0, 0, 0, 0)
        lv.setSpacing(12)
        card = Card('深度巡检')
        self.deep_environment = NoWheelComboBox()
        self.deep_address = QLineEdit()
        self.deep_address.setReadOnly(True)
        self.deep_username = QLineEdit()
        self.deep_password = QLineEdit()
        self.deep_password.setEchoMode(QLineEdit.Password)
        form = QGridLayout()
        form.addWidget(_field('环境', self.deep_environment), 0, 0, 1, 2)
        form.addWidget(_field('vCenter 地址', self.deep_address), 1, 0, 1, 2)
        form.addWidget(_field('用户名', self.deep_username), 2, 0)
        form.addWidget(_field('密码', self.deep_password), 2, 1)
        self.deep_event_days = NoWheelComboBox()
        for days in (7, 14, 30):
            self.deep_event_days.addItem(f'近 {days} 天', days)
        self.deep_event_days.setCurrentIndex(2)
        form.addWidget(_field('事件范围', self.deep_event_days), 3, 0, 1, 2)
        card.box.addLayout(form)
        self.deep_model = QCheckBox('启用大模型辅助')
        card.box.addWidget(self.deep_model)
        lv.addWidget(card)
        hosts = Card('ESXi 主机账号（可选）')
        self.deep_same_account = QCheckBox('所有主机用同一账号')
        hosts.header.addWidget(self.deep_same_account)
        self.deep_common_fields = QWidget()
        common = QHBoxLayout(self.deep_common_fields)
        common.setContentsMargins(0, 0, 0, 0)
        self.deep_common_username = QLineEdit()
        self.deep_common_password = QLineEdit()
        self.deep_common_password.setEchoMode(QLineEdit.Password)
        common.addWidget(_field('统一用户名', self.deep_common_username))
        common.addWidget(_field('统一密码', self.deep_common_password))
        self.deep_common_fields.hide()
        hosts.box.addWidget(self.deep_common_fields)
        toolbar = QHBoxLayout()
        self.deep_test = action('批量测试连接', self._deep_test_connections)
        self.deep_test_progress = label('未测试', 'muted')
        toolbar.addWidget(self.deep_test)
        toolbar.addWidget(self.deep_test_progress)
        toolbar.addStretch()
        hosts.box.addLayout(toolbar)
        self.deep_hosts = table_for(self, ['主机', '用户名', '密码', '测试结果', '本次怎么采'])
        self.deep_hosts.setMinimumHeight(150)
        self.deep_hosts.setMaximumHeight(340)
        self.deep_hosts.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        hosts.box.addWidget(self.deep_hosts)
        lv.addWidget(hosts)
        lv.addStretch()
        summary = Card('本次巡检')
        self._deep_summary = QVBoxLayout()
        summary.box.addLayout(self._deep_summary)
        self.deep_state = label('请先完成当前环境的标准巡检')
        self.deep_state.setWordWrap(True)
        summary.box.addWidget(self.deep_state)
        self.deep_failure_notice = QWidget()
        notice = QVBoxLayout(self.deep_failure_notice)
        notice.setContentsMargins(0, 0, 0, 0)
        self.deep_failure_text = label('', 'muted')
        self.deep_failure_text.setWordWrap(True)
        notice.addWidget(self.deep_failure_text)
        choices = QHBoxLayout()
        self.deep_continue = action('继续', self._deep_launch, primary=True)
        self.deep_back = action('返回修改', self._deep_return_to_accounts)
        choices.addWidget(self.deep_continue)
        choices.addWidget(self.deep_back)
        notice.addLayout(choices)
        self.deep_failure_notice.hide()
        summary.box.addWidget(self.deep_failure_notice)
        self.deep_start = action('开始故障隐患巡检', self._deep_start, primary=True)
        self.deep_start.setEnabled(False)
        self.deep_start.setFixedHeight(44)
        summary.box.addWidget(self.deep_start)
        self._deep_standard = action('先做标准巡检', lambda: self._nov_inspection_tabs.setCurrentIndex(0), quiet=True)
        summary.box.addWidget(self._deep_standard)
        self._deep_columns.addWidget(left, 135)
        self._deep_columns.addWidget(summary, 100, Qt.AlignTop)
        self._deep_form = body
        box.addWidget(body)
        self._deep_run = Card('深度巡检')
        self._deep_steps = InspectionSteps()
        for item, title in zip(self._deep_steps.labels, ['连接与采集', '分析', '生成报告', '结束']):
            item.setText(title)
        self._deep_run.box.addWidget(self._deep_steps)
        self._deep_progress = QProgressBar()
        self._deep_progress.setFixedHeight(6)
        self._deep_progress.setTextVisible(False)
        self._deep_run.box.addWidget(self._deep_progress)
        self._deep_phase_label = label('')
        self._deep_run.box.addWidget(self._deep_phase_label)
        self.deep_host_progress = table_for(self, ['主机', '来源', '当前类别', '已完成类别'])
        self.deep_host_progress.setMinimumHeight(180)
        self.deep_host_progress.setMaximumHeight(360)
        self.deep_host_progress.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._deep_run.box.addWidget(self.deep_host_progress)
        self.deep_cancel = action('停止并出报告', self._deep_cancel)
        self._deep_run.header.addWidget(self.deep_cancel)
        box.addWidget(self._deep_run)
        self._deep_run.hide()
        self._deep_output = Card()
        self._deep_numbers = QHBoxLayout()
        self._deep_output.box.addLayout(self._deep_numbers)
        self._deep_formats = QHBoxLayout()
        self._deep_output.box.addLayout(self._deep_formats)
        self.deep_results = table_for(self, ['结论', '检查项', '对象', '发现'])
        self.deep_results.setMinimumHeight(240)
        self.deep_results.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._deep_output.box.addWidget(self.deep_results)
        box.addWidget(self._deep_output)
        self._deep_output.hide()
        box.addStretch()
        self.deep_environment.currentIndexChanged.connect(self._deep_environment_changed)
        self.deep_same_account.toggled.connect(self._deep_common_changed)
        for control in (self.deep_username, self.deep_password):
            control.textChanged.connect(self._deep_summary_changed)
        self.deep_event_days.currentIndexChanged.connect(self._deep_summary_changed)
        self.deep_common_username.textChanged.connect(self._deep_summary_changed)
        self.deep_common_password.textChanged.connect(self._deep_summary_changed)
        from vstacklens.desktop.bestpractice_ui import BestPracticePanel, MODE_DESCRIPTIONS, MODE_NAMES
        from vstacklens.desktop.ui_components import TextTabs

        host = QWidget()
        modes = QVBoxLayout(host)
        modes.setContentsMargins(0, 0, 0, 0)
        modes.setSpacing(12)
        self._deep_modes = TextTabs(MODE_NAMES)
        modes.addWidget(self._deep_modes)
        description = label("", "muted")
        description.setWordWrap(True)
        modes.addWidget(description)
        self._deep_mode_description = description
        modes.addWidget(page)
        self._bp_panel = BestPracticePanel(self)
        modes.addWidget(self._bp_panel)

        def choose_mode(index):
            if index not in (0, 1):
                return
            description.setText(MODE_DESCRIPTIONS[index])
            page.setVisible(index == 0)
            self._bp_panel.setVisible(index == 1)
            if index == 0:
                self._bp_panel.password.clear()

        saved = self._bp_panel.settings.value("inspection/deep-mode", "fault")
        self._deep_modes.setCurrentIndex(int(saved == "bestpractice"))
        choose_mode(self._deep_modes.currentIndex())
        def remember_mode(index):
            choose_mode(index)
            self._bp_panel.settings.setValue("inspection/deep-mode", "bestpractice" if index == 1 else "fault")
            self._bp_panel.settings.sync()

        self._deep_modes.currentChanged.connect(remember_mode)
        self._deep_page = self._scroll_page(host)
        return self._deep_page

    def _deep_refresh(self, result):
        from vstacklens.application.report_names import environment_display_name

        if not hasattr(self, "deep_environment") or self._deep_worker is not None:
            return
        env_id = result.request.environment_id
        if env_id != self._environment_id:
            return
        # Account signals must see one complete environment/host model.
        with QSignalBlocker(self.deep_password), QSignalBlocker(self.deep_username):
            self._deep_base = result.home_view.get("deep_base", {})
            choices = [
                (env.environment_id, environment_display_name(env.name, env.address)) for env in self._environment_archives
            ]
            combo = self.deep_environment
            current = [(combo.itemData(i), combo.itemText(i)) for i in range(combo.count())]
            if current != choices or combo.currentData() != env_id:
                blocked = combo.blockSignals(True)
                try:
                    if current != choices:
                        combo.clear()
                        for key, title in choices:
                            combo.addItem(title, key)
                            combo.setItemData(combo.count() - 1, title, Qt.ToolTipRole)
                    combo.setCurrentIndex(max(0, combo.findData(env_id)))
                finally:
                    combo.blockSignals(blocked)
            env = next((item for item in self._environment_archives if item.environment_id == env_id), None)
            address = env.address if env else ""
            username = env.username if env else ""
            signature = (env_id, self._deep_base.get("standard_run_id"), address, username)
            expected_hosts = {
                (account_key(host), host["name"], host.get("address", ""))
                for host in self._deep_base.get("hosts", [])
            }
            displayed_hosts = {
                (account_key(host), host["name"], host.get("address", ""))
                for host, _user, _password in self._deep_host_fields
            }
            if signature != self._deep_identity or displayed_hosts != expected_hosts:
                self._deep_identity = signature
                self.deep_password.clear()
                self._deep_output.hide()
                self._deep_banner.hide()
                self.deep_address.setText(address)
                self.deep_username.setText(username)
                self._deep_rebuild_hosts()
        self._deep_summary_changed()
        self._bp_panel.sync_environment()

    def _deep_environment_changed(self,index):
        if self._deep_worker is None:
            self.deep_password.clear();self._deep_base={};self._deep_rebuild_hosts();self._deep_summary_changed();self._select_workbench_environment(self.deep_environment.currentData())

    def _deep_common_changed(self, *args):
        common = self.deep_same_account.isChecked()
        self.deep_common_fields.setVisible(common)
        for host, username, password in self._deep_host_fields:
            override = self._deep_host_overrides[account_key(host)]
            override.setVisible(common)
            enabled = not common or override.isChecked()
            username.setEnabled(enabled)
            password.setEnabled(enabled)
            username.setPlaceholderText('使用统一账号' if not enabled else '')
            password.setPlaceholderText('使用统一密码' if not enabled else '')
        self._deep_summary_changed()

    def _deep_rebuild_hosts(self):
        self.deep_hosts.setRowCount(0)
        self._deep_host_fields = []
        self._deep_host_overrides = {}
        self._deep_account_cache = {}
        self.deep_failure_notice.hide()
        for host in self._deep_base.get('hosts', []):
            index = row(self.deep_hosts, [host['name'], '', '', '未测试', '经 vCenter'])
            title = QWidget()
            box = QVBoxLayout(title)
            box.setContentsMargins(4, 2, 4, 2)
            box.setSpacing(2)
            box.addWidget(label(host['name']))
            override = QCheckBox('单独账号')
            box.addWidget(override)
            self.deep_hosts.setCellWidget(index, 0, title)
            self.deep_hosts.setRowHeight(index, 58)
            username, password = QLineEdit(), QLineEdit()
            password.setEchoMode(QLineEdit.Password)
            self.deep_hosts.setCellWidget(index, 1, username)
            self.deep_hosts.setCellWidget(index, 2, password)
            self._deep_host_fields.append((host, username, password))
            self._deep_host_overrides[account_key(host)] = override
            override.toggled.connect(self._deep_common_changed)
            username.textChanged.connect(self._deep_summary_changed)
            password.textChanged.connect(self._deep_summary_changed)
        self.deep_hosts.setProperty('measureCellWidgets', True)
        self.deep_hosts.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        for column in (3, 4):
            self.deep_hosts.horizontalHeader().setSectionResizeMode(column, QHeaderView.ResizeToContents)
        self._deep_common_changed()

    def _deep_credentials(self):
        rows = {account_key(host): {'username': user.text(), 'password': password.text(),
                                    'override': self._deep_host_overrides[account_key(host)].isChecked()}
                for host, user, password in self._deep_host_fields}
        return resolve_accounts(self._deep_base.get('hosts', []), rows=rows,
                                common_enabled=self.deep_same_account.isChecked(),
                                common_username=self.deep_common_username.text(),
                                common_password=self.deep_common_password.text())

    def _deep_current_checks(self):
        credentials = {connection.host_alias: connection for connection in self._deep_credentials()}
        checks, pending = [], []
        for host in self._deep_base.get('hosts', []):
            key, connection = account_key(host), credentials.get(host['name'])
            if connection is None:
                self._deep_account_cache.pop(key, None)
                checks.append({'host': host['name'], 'status': 'no_credentials', 'label': '未填 ESXi 账号', 'success': False})
                continue
            signature = credential_fingerprint(connection.username, connection.password)
            cached = self._deep_account_cache.get(key)
            if cached and cached['fingerprint'] == signature:
                checks.append(cached['result'])
            else:
                self._deep_account_cache.pop(key, None)
                pending.append(host)
                checks.append({'host': host['name'], 'status': 'pending', 'label': '未测试', 'success': False})
        return checks, pending

    @staticmethod
    def _deep_duration_hint(checks):
        count = len(checks)
        direct = sum(check.get('success') is True for check in checks)
        return f'{count} 台主机，直连 {direct} 台；通常 15～40 分钟，主机或日志多时更久'

    def _deep_summary_changed(self, *args):
        base = self._deep_base
        checks, pending = self._deep_current_checks()
        by_name = {check['host']: check for check in checks}
        for index, (host, user, password) in enumerate(self._deep_host_fields):
            check = by_name[host['name']]
            if check['status'] == 'pending' and self._deep_precheck_worker is not None:
                check = {**check, 'label': '测试中'}
            text = '直连' if check['success'] else '待预检' if check['status'] == 'pending' else '经 vCenter'
            self.deep_hosts.item(index, 3).setText(check['label'])
            self.deep_hosts.item(index, 4).setText(text)
            self.deep_hosts.setCellWidget(index, 3, status_badge('success' if check['success'] else 'unknown'
                                                               if check['status'] in {'pending',
                        'no_credentials'} else 'warning', check['label']))
        direct = sum(check['success'] for check in checks)
        vc = sum(check['status'] not in {'pending', 'success', 'management_ip'} for check in checks)
        reasons = Counter(check['label'] for check in checks if not check['success'] and check['status'] != 'pending')
        time_text = self._deep_duration_hint(checks)
        source_text = f'直连 {direct} 台 / 经 vCenter {vc} 台'
        if pending:
            source_text += f" / 待预检 {len(pending)} 台"
        if reasons:
            source_text += '（' + '、'.join(f"{'未填 ESXi 账号' if reason in {'未填ESXi账号', '未填 ESXi 账号'} else reason} {count} 台"
                for reason, count in reasons.items()) + '）'
        clear(self._deep_summary)
        self._deep_summary.addWidget(_kv([
            ('环境', self.deep_environment.currentText()),
            ('关联标准巡检', local_time(base['timestamp']) if base.get('timestamp') else '资料不足'),
            ('范围', f"日志：读完主机当前保留的全部内容；事件：近 {self.deep_event_days.currentData()} 天"),
            ('采集方式', source_text), ('预计耗时', time_text),
        ]))
        if base.get('standard_run_id'):
            self._deep_summary.itemAt(0).widget().setToolTip(base['standard_run_id'])
        self.deep_state.setText(base.get('reason', '') if not base.get('eligible') else '')
        self._deep_standard.setVisible(not base.get('eligible'))
        busy = self._deep_worker is not None
        self.deep_start.setEnabled(bool(base.get('eligible') and self.deep_username.text().strip()
                                        and self.deep_password.text() and not busy
                and not self._inspection_is_running()))
        self.deep_test.setEnabled(bool(self._deep_credentials()) and not busy)

    def _deep_test_connections(self, *, start_after=False, force=True):
        if self._deep_worker is not None:
            return
        credentials = self._deep_credentials()
        if not credentials:
            if start_after:
                self._deep_prepare_start()
            return
        all_by_name = {connection.host_alias: connection for connection in credentials}
        checks, pending = self._deep_current_checks()
        targets = [host for host in self._deep_base.get('hosts', []) if host['name'] in all_by_name]
        if not force:
            targets = pending
        if not targets:
            self._deep_prepare_start()
            return
        wanted = {host['name'] for host in targets}
        for host in targets:
            self._deep_account_cache.pop(account_key(host), None)
        selected = [connection for connection in credentials if connection.host_alias in wanted]
        self._deep_test_fingerprints = {
            account_key(host): credential_fingerprint(all_by_name[host['name']].username, all_by_name[host['name']].password)
            for host in targets
        }
        tuning = load_collection_tuning(self.service.config_path)
        worker = DeepPreflightWorker(targets, selected, tuning['deep_direct_concurrency'], self)
        self._deep_worker = self._deep_precheck_worker = worker
        self._deep_start_after_test = start_after
        self.deep_environment.setEnabled(False)
        self.deep_test_progress.setText(f'已测0/{len(targets)}')
        worker.progress.connect(lambda event: self.deep_test_progress.setText(f"已测{event['completed']}/{event['total']}"))
        worker.completed.connect(self._deep_precheck_results)
        worker.failed.connect(self.deep_state.setText)
        worker.finished.connect(lambda: self._deep_precheck_finished(worker))
        self._deep_summary_changed()
        self._nov_standard_form_changed()
        worker.start()

    def _deep_precheck_results(self, results):
        credentials = {connection.host_alias: connection for connection in self._deep_credentials()}
        by_name = {result['host']: result for result in results}
        for host in self._deep_base.get('hosts', []):
            connection = credentials.get(host['name'])
            key = account_key(host)
            if connection is None or host['name'] not in by_name:
                continue
            signature = credential_fingerprint(connection.username, connection.password)
            if signature == self._deep_test_fingerprints.get(key):
                self._deep_account_cache[key] = {'fingerprint': signature, 'result': by_name[host['name']]}
        self._deep_summary_changed()

    def _deep_precheck_finished(self, worker):
        self._deep_worker = self._deep_precheck_worker = None
        self.deep_environment.setEnabled(True)
        start_after = self._deep_start_after_test and not worker.isInterruptionRequested()
        self._deep_start_after_test = False
        worker.deleteLater()
        self._deep_summary_changed()
        self._nov_standard_form_changed()
        if start_after and not getattr(self, '_batch_closing', False):
            self._deep_prepare_start()

    def _deep_start(self):
        if not self.deep_start.isEnabled() or self._deep_worker is not None:
            return
        _, pending = self._deep_current_checks()
        if pending:
            self._deep_test_connections(start_after=True, force=False)
        else:
            self._deep_prepare_start()

    def _deep_prepare_start(self):
        checks, pending = self._deep_current_checks()
        if pending:
            self._deep_test_connections(start_after=True, force=False)
            return
        failures = [check for check in checks if not check['success'] and check['status'] != 'no_credentials']
        if failures:
            self.deep_failure_text.setText(f"{len(failures)}台主机将经 vCenter采集。可以继续，或返回修改账号后重新测试。")
            self.deep_failure_notice.show()
            self.deep_start.setEnabled(False)
        else:
            self._deep_launch()

    def _deep_return_to_accounts(self):
        self.deep_failure_notice.hide()
        self._deep_summary_changed()
        self.deep_hosts.setFocus()

    def _deep_launch(self):
        if self._deep_worker is not None:
            return
        base, config = self._deep_base, self.service.load_config()
        _, pending = self._deep_current_checks()
        if pending:
            self.deep_failure_notice.hide()
            self._deep_test_connections(start_after=True, force=False)
            return
        if base.get('environment_id') != self._environment_id:
            self.deep_state.setText('环境已变化，请重新选择并确认关联标准巡检。')
            return
        if not base.get('eligible') or not self.deep_password.text():
            return
        tuning = load_collection_tuning(self.service.config_path)
        request = DeepDesktopRequest(
            self._db_path(), base['environment_id'], base['standard_run_id'],
            VCenterConnectionInfo(base['host'], self.deep_username.text().strip(), self.deep_password.text(), base['port']),
            config.report_output_dir, self.service.config_path, self._deep_credentials(), None,
            self.deep_event_days.currentData(), self.deep_model.isChecked(),
            tuning['deep_direct_concurrency'], tuning['deep_vcenter_concurrency'],
        )
        worker = DeepDesktopWorker(request, self)
        self._deep_worker = worker
        self._deep_form.hide()
        self._deep_output.hide()
        self._deep_banner.hide()
        self._deep_run.show()
        self._deep_progress.setRange(0, 0)
        self._deep_progress_rows = {}
        self.deep_host_progress.setRowCount(0)
        self.deep_cancel.setEnabled(True)
        self.deep_password.clear()
        self.deep_common_password.clear()
        for _, _, password in self._deep_host_fields:
            password.clear()
        worker.phase.connect(self._deep_phase)
        worker.collection_progress.connect(self._deep_progress_changed)
        worker.completed.connect(self._deep_completed)
        worker.failed.connect(self._deep_failed)
        worker.cancelled.connect(self._deep_cancelled)
        worker.finished.connect(self._deep_finished)
        worker.start()
        self._update_global_run_chip()
        self._nov_standard_form_changed()

    def _deep_progress_changed(self, event):
        if 'state' in event:
            if event.get('entity_type') != 'vCenter':
                self._deep_host_progress_row(event)
            total, done = event.get('total'), event.get('completed', 0)
            headline = event.get('label') or '正在采集资料'
            if event.get('host_index'):
                headline = f"{headline}（第 {event['host_index']}/{event['total_hosts']} 台）"
            elif total:
                headline = f'{headline} {done}/{total}'
            detail = event.get('detail')
            if event['state'] == 'heartbeat':
                elapsed = int(event.get('elapsed_seconds', 0))
                detail = f'{detail}，已用时 {elapsed} 秒' if detail else f'已用时 {elapsed} 秒'
            if event.get('kind') == 'estimate':
                checks, _ = self._deep_current_checks()
                detail = self._deep_duration_hint(checks)
            self._deep_phase_label.setText(f'{headline} · {detail}' if detail else headline)
            if event.get('phase') != 'logs.host':
                self._deep_progress.setRange(0, max(1, total) if total is not None else 0)
                self._deep_progress.setValue(done)
            return
        if event.get('kind') == 'performance_progress':
            done, total = event.get('completed_objects', 0), event.get('total_objects', 0)
            self._deep_phase_label.setText(f"性能批量采集：{event.get('label', '正在读取')} {done}/{total}")
            return
        if event.get('kind') == 'estimate':
            checks, _ = self._deep_current_checks()
            self._deep_phase_label.setText('正在采集 · ' + self._deep_duration_hint(checks))
        if event.get('entity_type') == 'vCenter':
            return
        self._deep_host_progress_row(event)
        if 'total_hosts' in event:
            total, done = event['total_hosts'], event.get('completed_hosts', 0)
            self._deep_progress.setRange(0, max(1, total))
            self._deep_progress.setValue(done)
            self._deep_phase_label.setText(f'已完成 {done}/{total} 台主机')

    def _deep_host_progress_row(self, event):
        identifier = event.get('host_key') or event.get('host_id')
        if identifier and event.get('host'):
            if identifier not in self._deep_progress_rows:
                self._deep_progress_rows[identifier] = row(self.deep_host_progress, [event['host'], '', '', ''])
            index = self._deep_progress_rows[identifier]
            source = {'direct': '直连', 'vcenter': '经 vCenter', 'midstream_fallback': '中途回退'}.get(event.get('source_route'), '预检中')
            category = event.get('category') or ('已处理' if event.get('host_complete') else '准备读取')
            if event.get('state') == 'skipped':
                category = '本次未读取'
            values = [event['host'], source, category,
                      f"{event.get('completed_categories', 0)}/{event.get('total_categories', 7)}"]
            for column, value in enumerate(values):
                self.deep_host_progress.item(index, column).setText(str(value))

    def _deep_phase(self, phase):
        self._deep_phase_label.setText(phase)
        stage = 'reporting' if phase in {'生成报告', '报告生成'} else 'executing_rules' if phase == '分析' else 'collecting'
        self._deep_steps.set_phase(stage)
    def _deep_cancel(self):
        if self._deep_worker:self._deep_worker.request_cancel();self.deep_cancel.setEnabled(False);self._deep_phase_label.setText('正在停止，保留已采部分并生成报告')
    @database_view
    def _deep_failed(self,message):self._deep_banner.role='P1';self._deep_banner.title.setText('深度巡检失败');self._deep_banner.message.setText(message);self._deep_banner.show()
    @database_view
    def _deep_cancelled(self):self._deep_banner.role='border_strong';self._deep_banner.title.setText('深度巡检已取消');self._deep_banner.message.clear();self._deep_banner.show()
    def _deep_completed(self, outcome):
        from vstacklens.desktop.field_scope import worker_matches_database
        if not worker_matches_database(self):
            return
        self._deep_result = outcome
        state = outcome['state']
        roles = {'完成': 'success', '部分完成': 'border_strong', '部分交付': 'P2'}
        titles = {'完成': '深度巡检完成', '部分完成': '已停止并生成部分报告', '部分交付': '深度分析完成，交付待补齐'}
        self._deep_banner.role = roles.get(state, 'P1')
        title = titles.get(state, '深度巡检未完成：本机资源不足' if state == '本机资源不足' else '连接失败' if state == '连接失败' else '深度巡检未完成')
        self._deep_banner.title.setText(title)
        projection = outcome['projection']
        message = outcome['base']['environment_name'] + f" · {len(outcome['base']['hosts'])} 台主机"
        if state in {'连接失败', '本机资源不足'} and outcome.get('message'):
            message += '；' + outcome['message']
        if projection.get('warnings'):
            message += '；' + '；'.join(projection['warnings'])
        self._deep_banner.message.setText(message)
        self._deep_banner.show()
        clear(self._deep_numbers)
        clear(self._deep_formats)
        for key, caption in [('total', '检查项'), ('passed', '通过'), ('review', '需人工复核'), ('insufficient', '资料不足'), ('not_applicable', '不适用')]:
            if key in projection:
                self._deep_numbers.addWidget(label(str(projection[key]), 'stat', True))
                self._deep_numbers.addWidget(label(caption, 'muted'))
        for name, path in projection['formats'].items():
            self._deep_formats.addWidget(action('打开 ' + name, lambda _=False, target=path: self._open_path_safe(target),
                                                primary=name == 'HTML'))
        self._deep_formats.addWidget(action('打开目录', lambda: self._open_path_safe(outcome['folder'])))
        self._deep_formats.addWidget(action('重新配置', self._deep_show_form))
        self._deep_formats.addStretch()
        self.deep_results.setRowCount(0)
        for entry in projection['rows']:
            index = row(self.deep_results, [entry[key] for key in ('status', 'title', 'object', 'finding')])
            role = 'success' if entry['status'] == '通过' else 'warning' if entry['status'] == '需人工复核' else 'unknown'
            self.deep_results.setCellWidget(index, 0, status_badge(role, entry['status']))
        self.deep_results.setVisible(bool(projection['rows']))
        self.deep_results.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self._deep_output.show()
        self._refresh_all_data()

    def _deep_show_form(self):
        self._deep_account_cache.clear()
        self._deep_test_fingerprints.clear()
        self._deep_start_after_test = False
        self.deep_failure_notice.hide()
        self.deep_failure_text.clear()
        self._deep_result = None
        self._deep_form.show()
        self._deep_output.hide()
        self._deep_banner.hide()
        self._deep_summary_changed()
    def _deep_finished(self):
        worker=self._deep_worker;self._deep_worker=None
        if worker and getattr(worker, '_ui_database_path', self._db_path().resolve()) != self._db_path().resolve():
            with QSignalBlocker(self.deep_common_username), QSignalBlocker(self.deep_common_password), QSignalBlocker(self.deep_password):
                self.deep_common_username.clear()
                self.deep_common_password.clear()
                self.deep_password.clear()
            latest = getattr(self, '_last_desktop_display_result', None)
            if latest is not None and latest.request.db_path == self._db_path().resolve():
                self._deep_refresh(latest)
        if worker:worker.deleteLater()
        self._deep_run.hide()
        if not self._deep_output.isVisible():self._deep_form.show()
        self._deep_summary_changed();self._update_global_run_chip();self._nov_standard_form_changed()
