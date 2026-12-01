"""P-07..P-10 integration proposal. No engine or schema changes.

Parent integration:
* Mix this before Layout3a2bMixin. Wrap its factories with _new_*_page.
* About must call _new_about_page(self._legacy_license_page()), NOT
  _batch2_about_page(), whose manual glob already blocks before a wrapper runs.
* Call _nov_enable_autosave() once after _load_saved_config() and
  _close_choice_edited initialization, and _nov_special_band(band) on band change.
* app.py _persist_settings_config(): when _nov_settings_page exists, delegate
  to _nov_persist_model_metadata(); do not call _settings_config() there.
* Include _nov_manual_worker in existing _active_workers() named-worker list;
  existing close coordination may call request_cancel(), never terminate().
* Source limitations deliberately preserved: no usable log Cancel button because
  LogAnalysisWorker/LogAnalysisService have no cancellation interface. Upgrade
  scope is the actual whole vCenter: no pretend cluster filter without backend.
"""
from __future__ import annotations
from dataclasses import replace, asdict
from pathlib import Path
import sys
from PySide6.QtCore import QSize, Qt,QTimer,QThread,Signal,QRectF
from PySide6.QtGui import QPainter,QColor,QFont
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QFormLayout,QGridLayout,
    QBoxLayout,QStackedWidget,QListWidget,QPushButton,QLabel,QScrollArea,QTableWidget,
    QTableWidgetItem,QHeaderView,QLineEdit,QMenu,QApplication,QSizePolicy,QFrame)
from vstacklens.desktop.ui_components import Card,TextTabs,label,action,top_aligned_card
from vstacklens.desktop.widgets import PageHeader,status_badge
from vstacklens.desktop.layout3a import FoldSection
from vstacklens.desktop.layout3a2b import Layout3a2bMixin,RowForms,LOG_STEPS
from vstacklens.desktop.presentation import ui_text
from vstacklens.desktop.theme import COLORS, SIZES
from vstacklens.application.logging_config import APP_VERSION,runtime_log_path,runtime_mode


def shell(title,legacy):
    page=QWidget();box=QVBoxLayout(page);box.setContentsMargins(18,14,18,24);box.setSpacing(12)
    header=PageHeader(title);box.addWidget(header);legacy.setParent(page);legacy.hide()
    return page,box,header


def field(title, widget, *, spacing=3):
    body = QWidget()
    body.setObjectName('plainSurface')
    box = QVBoxLayout(body)
    box.setContentsMargins(0, 0, 0, 0)
    box.setSpacing(spacing)
    box.addWidget(label(title, 'muted'))
    box.addWidget(widget)
    return body


def path_row(control):
    parent=control.parentWidget()
    return parent if parent and isinstance(parent.layout(),QHBoxLayout) else control


def scrolling(body):
    area=QScrollArea();area.setWidgetResizable(True);area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff);area.setWidget(body);area.setMinimumWidth(0);return area


class CompatibilitySourceRow(QWidget):
    """Use one row when both source badges fit, otherwise stack them."""

    def __init__(self, *badges):
        super().__init__()
        self.badges = badges
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.box = QBoxLayout(QBoxLayout.LeftToRight, self)
        self.box.setContentsMargins(0, 0, 0, 0)
        self.box.setSpacing(6)
        for badge in badges:
            badge.setObjectName("compatibilitySource")
            badge.setMinimumHeight(22)
            self.box.addWidget(badge, alignment=Qt.AlignLeft | Qt.AlignVCenter)
        self.box.addStretch(1)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.reflow()

    def reflow(self):
        required = sum(badge.sizeHint().width() for badge in self.badges)
        required += self.box.spacing() * (len(self.badges) - 1)
        direction = QBoxLayout.LeftToRight if required <= self.width() else QBoxLayout.TopToBottom
        if self.box.direction() != direction:
            self.box.setDirection(direction)


class TaskSteps(QWidget):
    def __init__(self,titles):
        super().__init__();self.setObjectName('plainSurface');self.current=0;self.done=False;self.labels=[]
        box=QHBoxLayout(self);box.setContentsMargins(0,9,0,0);box.setSpacing(6)
        for title in titles:
            text=label(title,'muted');self.labels.append(text);box.addWidget(text,1)
    def set_step(self,index,done=False):
        self.current=index;self.done=done
        for n,text in enumerate(self.labels):
            font=QFont(text.font());font.setBold(n==index and not done);text.setFont(font)
            text.setProperty('foreground','text' if n<=index or done else 'subtext')
            text.style().unpolish(text);text.style().polish(text)
        self.update()
    def paintEvent(self,event):
        painter=QPainter(self)
        for n,text in enumerate(self.labels):
            rect=text.geometry();painter.fillRect(QRectF(rect.left(),1,rect.width(),3),QColor(COLORS['plot'] if n<=self.current or self.done else COLORS['border_strong']))


class ManualLookup(QThread):
    found=Signal(object)
    def request_cancel(self):self.requestInterruption()
    def run(self):
        root=Path(__file__).resolve().parents[3]
        roots=[root,root/'docs']
        if getattr(sys,'frozen',False):
            install=Path(sys.executable).resolve().parent;bundle=Path(getattr(sys,'_MEIPASS',install));roots=[install,install/'docs',bundle,bundle/'docs']
        for base in roots:
            if self.isInterruptionRequested():return
            try:
                for path in base.glob('*使用说明*'):
                    if self.isInterruptionRequested():return
                    if path.is_file() and path.suffix.lower() in {'.pdf','.html','.md','.txt'}:
                        self.found.emit(path);return
            except OSError:continue
        self.found.emit(None)


class NovemberSpecialMixin:
    def _queue_nov_special(self,*args):
        if '_nov_special_timer' not in self.__dict__:
            timer=QTimer(self);timer.setSingleShot(True);timer.timeout.connect(self._nov_sync_special);self._nov_special_timer=timer
        self._nov_special_timer.start(0)

    def _nov_sync_special(self):
        if '_nov_log_page' in self.__dict__:self._nov_log_sync()
        if '_nov_upgrade_page' in self.__dict__:self._nov_upgrade_sync()

    def _new_log_page(self,legacy):
        page, box, head = shell('日志分析', legacy)
        self._nov_log_page = page
        self._nov_log_columns = QBoxLayout(QBoxLayout.LeftToRight)
        self._nov_log_columns.setSpacing(12)
        box.addLayout(self._nov_log_columns, 1)
        config = Card()
        config.setMaximumWidth(440)
        self._nov_log_config = config
        config.box.addWidget(field('日志包',path_row(self.log_bundle_input)))
        self.log_problem_input.setMinimumHeight(92)
        self.log_problem_input.setMaximumHeight(132)
        config.box.addWidget(field('问题描述', self.log_problem_input, spacing=6))
        self.log_cloud_enabled_input.setText('启用大模型辅助分析')
        config.box.addWidget(self.log_cloud_enabled_input)
        config.box.addWidget(self.log_privacy_notice)
        self._nov_log_configuration_notice = label('')
        self._nov_log_configuration_notice.setWordWrap(True)
        config.box.addWidget(self._nov_log_configuration_notice)
        self._nov_log_models = QWidget()
        self._nov_log_models.setObjectName('plainSurface')
        model = QHBoxLayout(self._nov_log_models)
        model.setContentsMargins(0, 0, 0, 0)
        model.setSpacing(10)
        model.addWidget(field('模型配置', self.log_model_profile_combo), 1)
        model.addWidget(field('模型', self.log_model_input), 1)
        config.box.addWidget(self._nov_log_models)
        self.log_start_button.setText('开始分析')
        self.log_start_button.setFixedHeight(40)
        config.box.addWidget(self.log_start_button)
        self.log_cancel_button = action('取消', self._cancel_log_analysis)
        self.log_cancel_button.hide()
        config.box.addWidget(self.log_cancel_button)
        config.box.addStretch()
        self._nov_log_input_scroll = scrolling(top_aligned_card(config))
        self._nov_log_input_scroll.setFixedWidth(440)
        self._nov_log_columns.addWidget(self._nov_log_input_scroll, 0)
        right = QWidget()
        right.setObjectName('plainSurface')
        rb = QVBoxLayout(right)
        rb.setContentsMargins(0, 0, 0, 0)
        rb.setSpacing(12)
        self._nov_log_empty = Card()
        empty = label('选择日志包后开始分析', 'detail')
        empty.setAlignment(Qt.AlignCenter)
        self._nov_log_empty.box.addWidget(empty, 1)
        rb.addWidget(self._nov_log_empty, 1)
        self._nov_log_progress = Card('正在分析')
        self._nov_log_steps = TaskSteps(LOG_STEPS)
        self._nov_log_progress.box.addWidget(self._nov_log_steps)
        self.log_progress_bar.setTextVisible(False)
        self.log_progress_bar.setFixedHeight(6)
        self._nov_log_progress.box.addWidget(self.log_progress_bar)
        self._nov_log_progress.box.addStretch(1)
        rb.addWidget(self._nov_log_progress, 1)
        self._nov_log_result = Card('分析结果')
        result_body = QWidget()
        result_body.setObjectName('plainSurface')
        result_layout = QVBoxLayout(result_body)
        result_layout.setContentsMargins(0, 0, 6, 0)
        result_layout.addWidget(self.log_stage_label)
        result_layout.addWidget(self.log_status_label)
        self._nov_log_model_result = label('')
        self._nov_log_model_result.setWordWrap(True)
        result_layout.addWidget(self._nov_log_model_result)
        self._nov_log_values={}
        for title in ('判断','证据','建议'):
            text = label('')
            text.setWordWrap(True)
            self._nov_log_values[title] = text
            result_layout.addWidget(field(title, text))
        result_layout.addStretch(1)
        self._nov_log_result_scroll = scrolling(result_body)
        self._nov_log_result_scroll.setFrameShape(QFrame.NoFrame)
        self._nov_log_result.box.addWidget(self._nov_log_result_scroll, 1)
        actions=QHBoxLayout()
        for title,button in [('打开 HTML',self.open_log_html_button),('打开 Word',self.open_log_word_button),
            ('打开目录',self.open_log_dir_button)]:
            button.setText(title)
            button.setObjectName('primaryButton' if title == '打开 HTML' else 'outlineButton')
            actions.addWidget(button)
        actions.addStretch()
        self._nov_log_result.box.addLayout(actions)
        rb.addWidget(self._nov_log_result, 1)
        right.setMinimumHeight(170)
        self._nov_log_columns.addWidget(right, 1)
        more = QPushButton('更多')
        more.setObjectName('quietButton')
        menu = QMenu(more)
        menu.addAction('刷新模型列表',self._refresh_log_profile_models)
        menu.addAction('复制分析记录',lambda:QApplication.clipboard().setText(self.log_result_summary.toPlainText()))
        # Existing editable report metadata/output remains reachable without adding helper text.
        menu.addAction('输出设置',lambda:self._nov_log_output())
        more.setMenu(menu)
        head.add_action(more)
        self.log_result_summary.textChanged.connect(self._queue_nov_special)
        self.log_cloud_enabled_input.toggled.connect(self._queue_nov_special)
        self.log_model_profile_combo.currentIndexChanged.connect(self._queue_nov_special)
        self.log_model_input.currentTextChanged.connect(self._queue_nov_special)
        self.privacy_level_combo.currentIndexChanged.connect(self._queue_nov_special)
        self._nov_log_sync()
        return page

    def _nov_log_output(self):
        # Reuse the existing input controls in a small configuration dialog.
        from PySide6.QtWidgets import QDialog
        if '_nov_log_output_dialog' not in self.__dict__:
            d=QDialog(self);d.setWindowTitle('日志输出设置');b=QVBoxLayout(d)
            for title,widget in [('客户名称',self.log_customer_input),('报告名称',self.log_report_title_input),('输出目录',path_row(self.log_report_dir_input))]:b.addWidget(field(title,widget))
            b.addWidget(action('关闭',d.accept));self._nov_log_output_dialog=d
        self._nov_log_output_dialog.show();self._nov_log_output_dialog.raise_()

    def _log_task_phase_changed(self,phase):
        Layout3a2bMixin._log_task_phase_changed(self,phase)
        if '_nov_log_page' in self.__dict__:self._queue_nov_special()

    def _batch2_log_privacy(self, *args):
        if 'log_privacy_notice' not in self.__dict__:
            return
        Layout3a2bMixin._batch2_log_privacy(self, *args)
        if '_nov_log_page' in self.__dict__:
            self._nov_log_models.setVisible(self.log_cloud_enabled_input.isChecked())
            self._queue_nov_special()

    def _nov_log_sync(self):
        phase = self.log_workspace.phase
        self._nov_log_empty.setVisible(phase == 'idle')
        self._nov_log_progress.setVisible(phase == 'running')
        self._nov_log_result.setVisible(phase in {'completed', 'failed', 'cancelled'})
        self._nov_log_steps.set_step(self._log_step_index, phase == 'completed')
        self._nov_log_models.setVisible(self.log_cloud_enabled_input.isChecked())
        self.log_model_input.setToolTip(self.log_cloud_status_label.text())
        self._nov_log_model_notice()
        result=self.current_log_result
        self._nov_log_model_result.setText(self._nov_log_result_mode(result))
        if result is None:
            self._nov_log_values['判断'].setText(
                self.log_result_summary.toPlainText() if phase in {'failed', 'cancelled'} else '')
            self._nov_log_values['证据'].clear()
            self._nov_log_values['建议'].clear()
            return
        from vstacklens.application.log_analysis_service import log_analysis_display_stats
        diagnosis = result.diagnosis or {}
        stats = log_analysis_display_stats(result.summary, diagnosis, result.findings)
        from vstacklens.reports.log_analysis_report import (_diagnosis_current_judgement, _triage_evidence_chain,
            _log_check_recommendations)
        conclusion=_diagnosis_current_judgement(diagnosis)
        chain=_triage_evidence_chain(diagnosis)
        steps = _log_check_recommendations(
            {'diagnosis': diagnosis,
                'recommendations': [f.get('recommendation') for f in result.findings if f.get('recommendation')]})
        def line(item):
            if isinstance(item, dict):
                return str(
                    item.get('action') or item.get('recommendation') or item.get('text') or item.get('title') or '')
            return str(item)
        self._nov_log_values['判断'].setText(ui_text(str(conclusion)))
        self._nov_log_values['证据'].setText(
            ui_text('\n'.join((str(r.get('message') or r.get('relevance') or '') for r in chain[:3])))
            or f'{stats['key_evidence']} 项关键证据')
        self._nov_log_values['建议'].setText(
            ui_text(
                '\n'.join(filter(None, (line(item) for item in steps))) or str(stats['recommendations']) + ' 项建议处理项'))

    def _nov_log_model_notice(self):
        message = ''
        if self.log_cloud_enabled_input.isChecked():
            profile = self._selected_log_profile()
            if self._current_privacy_level() == 'local-only':
                message = '当前仅允许本地处理，本次只做离线分析'
            elif profile is None or not profile.api_key.strip():
                message = '未配置模型密钥，本次只做离线分析'
            elif not profile.api_url.strip():
                message = '未配置模型地址，本次只做离线分析'
        self._nov_log_configuration_notice.setText(message)
        self._nov_log_configuration_notice.setVisible(bool(message))

    @staticmethod
    def _nov_log_result_mode(result):
        if result is None:
            return ''
        diagnosis = result.diagnosis if isinstance(result.diagnosis, dict) else {}
        engine = diagnosis.get('diagnosis_engine') or {}
        quality = engine.get('model_quality')
        if engine.get('model_used') is True and quality == 'accepted':
            return '本次已使用大模型辅助分析'
        if engine.get('model_used') is True and quality == 'downgraded':
            return '本次使用模型辅助粗排查，结论仍需核对'
        if engine.get('api_response_received') or engine.get('model_used'):
            return '模型返回内容未被采用，本次只做离线分析'
        if engine.get('api_call_attempted') or engine.get('fallback_reason'):
            return '模型调用未成功，本次只做离线分析'
        return '本次只做离线分析，未使用模型'

    def _new_upgrade_page(self,legacy):
        page, box, head = shell('升级兼容性', legacy)
        self._nov_upgrade_page = page
        self._nov_upgrade_columns = QBoxLayout(QBoxLayout.LeftToRight)
        self._nov_upgrade_columns.setSpacing(12)
        box.addLayout(self._nov_upgrade_columns, 1)
        config = Card()
        config.setMaximumWidth(480)
        self._nov_upgrade_config = config
        config.box.addWidget(field('目标 ESXi 版本',self.upgrade_release_combo))
        self._nov_upgrade_modes = TextTabs(['连接 vCenter', '导入支持包'])
        self._nov_upgrade_modes.currentChanged.connect(
            lambda i: self.upgrade_collection_combo.setCurrentIndex(
                self.upgrade_collection_combo.findData('vcenter' if i == 0 else 'support_bundle')))
        config.box.addWidget(field('采集方式', self._nov_upgrade_modes))
        self._nov_upgrade_form = QFormLayout()
        self._nov_upgrade_form.setLabelAlignment(Qt.AlignLeft)
        self._nov_upgrade_form.setSpacing(8)
        # Actual backend only supports whole-vCenter collection. No nonfunctional cluster selector.
        self._nov_upgrade_scope = label('全部主机')
        self._nov_upgrade_form.addRow('范围', self._nov_upgrade_scope)
        self._nov_upgrade_form.addRow('vCenter 地址', self.upgrade_vcenter_input)
        self._nov_upgrade_form.addRow('客户名称', self.upgrade_customer_input)
        self._nov_upgrade_credentials = QWidget()
        credentials = QHBoxLayout(self._nov_upgrade_credentials)
        credentials.setContentsMargins(0, 0, 0, 0)
        credentials.addWidget(field("用户名", self.upgrade_username_input, spacing=6), 1)
        credentials.addWidget(field("密码", self.upgrade_password_input, spacing=6), 1)
        self._nov_upgrade_form.addRow(self._nov_upgrade_credentials)
        self._nov_upgrade_bundle = path_row(self.upgrade_bundle_input)
        self._nov_upgrade_form.addRow('支持包', self._nov_upgrade_bundle)
        config.box.addLayout(self._nov_upgrade_form)
        hcl = QWidget()
        hcl.setObjectName('plainSurface')
        hb = QVBoxLayout(hcl)
        hb.setContentsMargins(0, 0, 0, 0)
        hform = QFormLayout()
        for title, control in [('HCL 数据源', self.upgrade_hcl_source_combo), ('导入方式', self.upgrade_hcl_mode_combo),
            ('本地文件', path_row(self.upgrade_hcl_path_input)), ('Client ID', self.upgrade_hcl_vcg_id_input),
            ('Client Secret', self.upgrade_hcl_vcg_secret_input)]:
            hform.addRow(title, control)
        hform.setRowVisible(self.upgrade_hcl_mode_combo, self.upgrade_hcl_mode_combo.count() > 1)
        self._nov_upgrade_hcl_sources = CompatibilitySourceRow(self.upgrade_vcg_badge, self.upgrade_vsan_badge)
        hb.addWidget(self._nov_upgrade_hcl_sources)
        hb.addWidget(self.upgrade_hcl_status_label)
        hb.addLayout(hform)
        hb.addWidget(self.upgrade_hcl_import_status)
        hb.addWidget(self.upgrade_hcl_import_button)
        self._nov_upgrade_hcl = FoldSection('兼容性数据', hcl)
        config.box.addWidget(self._nov_upgrade_hcl)
        self.upgrade_form=RowForms(self._nov_upgrade_form,hform)
        self.upgrade_start_button.setText('开始检查')
        self.upgrade_start_button.setFixedHeight(40)
        config.box.addWidget(self.upgrade_start_button)
        config.box.addStretch()
        self._nov_upgrade_input_scroll = scrolling(top_aligned_card(config))
        self._nov_upgrade_input_scroll.setFixedWidth(480)
        self._nov_upgrade_columns.addWidget(self._nov_upgrade_input_scroll, 0)
        right = QWidget()
        right.setObjectName('plainSurface')
        rb = QVBoxLayout(right)
        rb.setContentsMargins(0, 0, 0, 0)
        rb.setSpacing(12)
        metrics = Card()
        numbers = QHBoxLayout()
        self._nov_upgrade_numbers = {}
        for key,title in [('total','设备'),('passed','通过'),('failed','不通过'),('unknown','无法确定'),('excluded','不适用')]:
            pair = QVBoxLayout()
            v = label('—', 'stat')
            self._nov_upgrade_numbers[key] = v
            pair.addWidget(v)
            pair.addWidget(label(title, 'muted'))
            numbers.addLayout(pair, 1)
        metrics.box.addLayout(numbers)
        self._nov_upgrade_excluded_reason = label('')
        self._nov_upgrade_excluded_reason.setWordWrap(True)
        self._nov_upgrade_excluded_reason.hide()
        metrics.box.addWidget(self._nov_upgrade_excluded_reason)
        rb.addWidget(metrics)
        result = Card('检查结果')
        result.header.addWidget(self.upgrade_stage_label)
        self.upgrade_open_html_button.setText('打开报告')
        result.header.addWidget(self.upgrade_open_html_button)
        result.header.addWidget(self.upgrade_cancel_button)
        result.box.addWidget(self.upgrade_status_label)
        self._nov_upgrade_failure = label('')
        self._nov_upgrade_failure.setWordWrap(True)
        result.box.addWidget(self._nov_upgrade_failure)
        self.upgrade_progress_bar.setFixedHeight(6)
        self.upgrade_progress_bar.setTextVisible(False)
        result.box.addWidget(self.upgrade_progress_bar)
        self._nov_upgrade_waiting = label('等待检查', 'muted')
        self._nov_upgrade_waiting.setAlignment(Qt.AlignCenter)
        result.box.addWidget(self._nov_upgrade_waiting, 1)
        self._nov_upgrade_table = QTableWidget(0, 4)
        self._nov_upgrade_table.setHorizontalHeaderLabels(['设备', '检查项', '结果', '建议'])
        self._prepare_table(self._nov_upgrade_table)
        self._nov_upgrade_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self._nov_upgrade_table.setMinimumHeight(220)
        result.box.addWidget(self._nov_upgrade_table, 1)
        rb.addWidget(result, 1)
        self._nov_upgrade_columns.addWidget(scrolling(right), 1)
        self.upgrade_collection_combo.currentIndexChanged.connect(self._nov_upgrade_mode)
        self.upgrade_result_summary.textChanged.connect(self._queue_nov_special)
        more = QPushButton('更多')
        more.setObjectName('quietButton')
        menu = QMenu(more)
        menu.addAction('复制检查记录', lambda: QApplication.clipboard().setText(self.upgrade_result_summary.toPlainText()))
        menu.addAction('报告与 vSAN 设置', self._nov_upgrade_output)
        more.setMenu(menu)
        head.add_action(more)
        self._nov_upgrade_mode()
        self._nov_upgrade_sync()
        return page

    def _nov_upgrade_output(self):
        from PySide6.QtWidgets import QDialog

        if '_nov_upgrade_output_dialog' not in self.__dict__:
            dialog = QDialog(self)
            dialog.setWindowTitle('兼容性报告设置')
            box = QVBoxLayout(dialog)
            for title, widget in (
                ('报告正文标题', self.upgrade_report_title_input),
                ('vSAN 检查', self.upgrade_vsan_combo), ('输出目录', path_row(self.upgrade_report_dir_input)),
            ):
                box.addWidget(field(title, widget))
            box.addWidget(action('关闭', dialog.accept))
            self._nov_upgrade_output_dialog = dialog
        self._nov_upgrade_output_dialog.show()
        self._nov_upgrade_output_dialog.raise_()

    def _nov_upgrade_mode(self,*args):
        vcenter=self.upgrade_collection_combo.currentData()=='vcenter'
        blocked = self._nov_upgrade_modes.blockSignals(True)
        self._nov_upgrade_modes.setCurrentIndex(0 if vcenter else 1)
        self._nov_upgrade_modes.blockSignals(blocked)
        for widget in (self._nov_upgrade_scope, self.upgrade_vcenter_input, self._nov_upgrade_credentials):
            self._nov_upgrade_form.setRowVisible(widget, vcenter)
        self._nov_upgrade_form.setRowVisible(self._nov_upgrade_bundle,not vcenter)
        if vcenter:
            self._sync_upgrade_customer()
        else:
            self.upgrade_customer_input.clear()
            self._upgrade_customer_source = None
        self._upgrade_hcl_import_options_changed()

    def _upgrade_task_phase_changed(self,phase):
        Layout3a2bMixin._upgrade_task_phase_changed(self,phase)
        if '_nov_upgrade_page' in self.__dict__:self._queue_nov_special()

    def _nov_upgrade_sync(self):
        result = self.current_upgrade_result
        phase = self.upgrade_workspace.phase
        self.upgrade_stage_label.setVisible(phase != 'idle')
        self.upgrade_status_label.setVisible(phase != 'idle')
        self.upgrade_progress_bar.setVisible(phase == 'running')
        self.upgrade_cancel_button.setVisible(phase == 'running')
        self.upgrade_open_html_button.setVisible(bool(result and result.html_path))
        for key,control in self._nov_upgrade_numbers.items():
            value = result.summary.get(key) if result and (not result.connection_diagnostic) else None
            control.setText('—' if value is None else str(value))
            control.setProperty('foreground', 'subtext' if value in (None, 0) else 'text')
            control.style().unpolish(control)
            control.style().polish(control)
        excluded = []
        for device in result.device_results if result and not result.connection_diagnostic else []:
            classification = device.get('report_classification') or {}
            if classification.get('code') == 'X':
                note = classification.get('note')
                if note and note not in excluded:
                    excluded.append(ui_text(note))
        self._nov_upgrade_excluded_reason.setText('；'.join(excluded))
        self._nov_upgrade_excluded_reason.setVisible(bool(excluded))
        self._nov_upgrade_failure.setVisible(phase in {'failed','cancelled'})
        self._nov_upgrade_failure.setText(
            ui_text(self.upgrade_failure_text.text() or self.upgrade_result_summary.toPlainText())
            if phase in {'failed', 'cancelled'} else '')
        self._nov_upgrade_waiting.setVisible(phase == 'idle')
        self._nov_upgrade_table.setVisible(phase != 'idle' and (
            phase not in {'failed', 'cancelled'} or self.upgrade_result_tree.topLevelItemCount() > 0))
        self._nov_upgrade_table.clearSpans()
        self._nov_upgrade_table.setRowCount(0)
        translations = {'nic': '网卡', 'hba': '存储控制器', 'storage_controller': '存储控制器', 'controller': '存储控制器', 'disk': '磁盘',
            'physical_disk': '磁盘', 'server': '服务器'}
        tree=self.upgrade_result_tree
        for parent_index in range(tree.topLevelItemCount()):
            parent=tree.topLevelItem(parent_index)
            for n in range(parent.childCount()):
                item = parent.child(n)
                r = self._nov_upgrade_table.rowCount()
                self._nov_upgrade_table.insertRow(r)
                values=[item.text(1),translations.get(item.text(0),ui_text(item.text(0))),item.text(2),item.text(4)]
                for col,value in enumerate(values):
                    cell = QTableWidgetItem(ui_text(value))
                    cell.setToolTip(ui_text(item.text(3)))
                    self._nov_upgrade_table.setItem(r, col, cell)
                status = 'success' if item.text(2) in {'通过', '符合'} else 'failed' if item.text(2) in {'不通过',
                    '需处理'} else 'unknown'
                self._nov_upgrade_table.setCellWidget(r, 2, status_badge(status, item.text(2)))
                self._nov_upgrade_table.setRowHeight(r, 40)

    def _nov_set_upgrade_hcl_dates(self, dates):
        stamps = ' / '.join(dict.fromkeys(filter(None, dates)))
        section = self._nov_upgrade_hcl
        section.title = '兼容性数据' + (' · ' + stamps if stamps else '')
        section.toggle.setText(('› ' if section.body.isHidden() else '↓ ') + section.title)
        self._nov_upgrade_hcl_sources.reflow()

    def _new_settings_page(self,legacy):
        buttons={b.text():b for b in legacy.findChildren(QPushButton)}
        from vstacklens.desktop.navigation_icons import NavigationDelegate
        from vstacklens.desktop.november_lists import page_shell

        page, box, head = page_shell('系统设置', legacy)
        self._nov_settings_page = page
        self._nov_autosave_ready = False
        self._nov_saved_label = label('', 'muted')
        self._nov_saved_label.setProperty('foreground', 'success')
        head.title_row.addWidget(self._nov_saved_label)
        self._nov_saved_timer = QTimer(self)
        self._nov_saved_timer.setSingleShot(True)
        self._nov_saved_timer.timeout.connect(self._nov_saved_label.clear)
        row = QHBoxLayout()
        row.setSpacing(16)
        nav = QListWidget()
        nav.setObjectName('settingsCategories')
        nav.setSpacing(0)
        nav.setFixedWidth(150)
        nav.setMouseTracking(True)
        nav.setItemDelegate(NavigationDelegate(nav, grouped=False))
        nav.addItems(['界面与报告', '本地数据', '模型配置', '账号安全', '隐私', '关闭窗口'])
        for index in range(nav.count()):
            nav.item(index).setSizeHint(QSize(0, SIZES["navigation_row"]))
        nav.setFixedHeight(nav.count() * SIZES["navigation_row"])
        self._nov_settings_stack = QStackedWidget()
        row.addWidget(nav, alignment=Qt.AlignTop)
        row.addWidget(self._nov_settings_stack, 1)
        box.addLayout(row, 1)
        nav.currentRowChanged.connect(self._nov_settings_stack.setCurrentIndex)
        cards=[]
        for _ in range(6):
            c = Card()
            c.box.setAlignment(Qt.AlignTop)
            area = scrolling(top_aligned_card(c))
            area.setFrameShape(QFrame.NoFrame)
            self._nov_settings_stack.addWidget(area)
            cards.append(c)
        self._nov_theme_tabs = TextTabs(['深色', '浅色'])
        self._nov_theme_tabs.currentChanged.connect(
            lambda i: self.ui_theme_combo.setCurrentIndex(self.ui_theme_combo.findData('dark' if i == 0 else 'light')))
        self.ui_theme_combo.currentIndexChanged.connect(self._nov_theme_sync)
        cards[0].box.addWidget(field('界面主题', self._nov_theme_tabs))
        cards[0].box.addWidget(field('报告输出目录', path_row(self.default_report_dir_input)))
        cards[1].box.addWidget(field('数据库', path_row(self.db_path_input)))
        cards[1].box.addWidget(field('规则包', path_row(self.rulepack_path_input)))
        cards[1].box.addWidget(self.rulepack_status_label)
        cards[1].box.addWidget(action('校验本地规则', self._validate_rulepack))
        cards[1].box.addWidget(self.rulepack_validation_result)
        # Profile editing controls remain the actual existing controls.
        cards[2].box.addWidget(field('模型配置',path_row(self.settings_model_profile_combo)))
        fields = [('profile_name', '配置名称', self.settings_profile_name_input),
            ('provider', '服务商', self.settings_profile_provider_combo),
            ('api_url', 'API 地址', self.settings_profile_api_url_input),
            ('api_key', 'API Key', self.settings_profile_api_key_input),
            ('timeout_seconds', '超时', self.settings_profile_timeout_input),
            ('default_model', '模型', self.settings_profile_default_model_combo)]
        for key, title, control in fields:
            cards[2].box.addWidget(field(title, control))
            self._nov_bind_profile(key, control)
        cards[2].box.addWidget(self.settings_profile_status_label)
        actions = QHBoxLayout()
        actions.addWidget(self.settings_test_connection_button)
        actions.addWidget(action('刷新模型列表', self._refresh_settings_profile_models))
        actions.addWidget(action('设为默认', self._nov_default_profile))
        cards[2].box.addLayout(actions)
        for name,callback in [('新增',self._nov_add_profile),('删除',self._nov_delete_profile)]:
            # Old profile-row buttons must not keep the former unsaved-only behavior.
            b=buttons.get(name)
            if b:
                b.clicked.disconnect()
                b.clicked.connect(callback)
        for title, control in [('当前密码', self.current_password_input), ('新密码', self.new_password_input),
            ('确认新密码', self.confirm_password_input)]:
            cards[3].box.addWidget(field(title, control))
        cards[3].box.addWidget(action('修改密码',self._change_local_password,primary=True))
        policy = [('min_length', '最小长度', self.password_min_length_input),
            ('require_digit', '', self.password_require_digit_input),
            ('require_mixed_case', '', self.password_require_mixed_case_input),
            ('require_special', '', self.password_require_special_input)]
        for key,title,control in policy:
            cards[3].box.addWidget(field(title,control) if title else control)
            (control.editingFinished if key == 'min_length' else control.toggled).connect(lambda *_a, k=key,
                c=control: self._nov_save_policy(k, c.value() if k == 'min_length' else c.isChecked()))
        cards[4].box.addWidget(field('日志发送给模型前', self.privacy_level_combo))
        self.privacy_level_combo.activated.connect(
            lambda *_: self._nov_save_cfg_field('security_privacy_level', self.privacy_level_combo.currentData()))
        cards[5].box.addWidget(field('点击关闭按钮时', self.close_choice_combo))
        self.close_choice_combo.activated.connect(self._nov_save_close)
        for key, control in [('db_path', self.db_path_input), ('rulepack_path', self.rulepack_path_input),
            ('report_output_dir', self.default_report_dir_input)]:
            control.editingFinished.connect(lambda k=key, c=control: self._nov_save_cfg_field(k, Path(c.path_value())))
        self._nov_theme_sync()
        nav.setCurrentRow(0)
        return page

    def _nov_enable_autosave(self):self._nov_autosave_ready=True

    def _nov_saved(self):
        if not getattr(self,'_nov_autosave_ready',False):return
        self._nov_saved_label.setProperty('foreground','success');self._nov_saved_label.setText('已自动保存');self._nov_saved_timer.start(3000)

    def _nov_save_failed(self,exc):
        self._nov_saved_label.setProperty('foreground','P1');self._nov_saved_label.setText('保存失败');self._nov_saved_label.setToolTip(type(exc).__name__)

    def _nov_theme_sync(self,*args):
        if '_nov_theme_tabs' not in self.__dict__:return
        blocked=self._nov_theme_tabs.blockSignals(True);self._nov_theme_tabs.setCurrentIndex(0 if self.ui_theme_combo.currentData()=='dark' else 1);self._nov_theme_tabs.blockSignals(blocked);self._nov_saved()

    def _nov_save_cfg_field(self,key,value):
        if not getattr(self,'_nov_autosave_ready',False):return
        cfg=self.service.load_config()
        if getattr(cfg,key)==value:return
        try:
            setattr(cfg,key,value);self.service.save_config(cfg);self._nov_saved()
            if key=='db_path':self._refresh_all_data()
        except Exception as exc:self._nov_save_failed(exc)

    def _nov_bind_profile(self,key,control):
        def save(*_args):
            value=control.value() if key=='timeout_seconds' else control.currentData() if key=='provider' else control.currentText() if key=='default_model' else control.text()
            self._nov_save_profile_field(key,value)
        if isinstance(control,QLineEdit):control.editingFinished.connect(save)
        elif key=='timeout_seconds':control.editingFinished.connect(save)
        else:
            control.activated.connect(save)
            if key=='default_model' and control.lineEdit():control.lineEdit().editingFinished.connect(save)

    def _nov_save_profile_field(self,key,value):
        if not getattr(self,'_nov_autosave_ready',False) or self._model_profile_form_loading:return
        selected=self._selected_settings_profile()
        if selected is None:return
        cfg=self.service.load_config();saved=next((p for p in cfg.model_config_profiles if p.profile_id==selected.profile_id),None)
        if saved is None:return
        value=value.strip() if isinstance(value,str) else value
        if key=='api_key' and not value:return # Existing blank-means-retain behavior.
        if getattr(saved,key)==value:return
        try:
            replacement=replace(saved,**{key:value}).normalized();cfg.model_config_profiles=[replacement if p.profile_id==saved.profile_id else p for p in cfg.model_config_profiles];self.service.save_config(cfg);self._nov_saved()
        except Exception as exc:self._nov_save_failed(exc)

    def _nov_add_profile(self):
        self._add_model_profile();cfg=self.service.load_config();ids={p.profile_id for p in cfg.model_config_profiles}
        cfg.model_config_profiles.extend(replace(p) for p in self._model_profiles if p.profile_id not in ids);self._nov_write_config(cfg)

    def _nov_delete_profile(self):
        self._delete_model_profile();cfg=self.service.load_config();current={p.profile_id:p for p in self._model_profiles}
        cfg.model_config_profiles=[replace(p,is_default=current[p.profile_id].is_default) for p in cfg.model_config_profiles if p.profile_id in current]
        if not cfg.model_config_profiles:cfg.model_config_profiles=[replace(next(iter(current.values())))]
        self._nov_write_config(cfg)

    def _nov_default_profile(self):
        self._set_default_model_profile();cfg=self.service.load_config();selected=self._selected_settings_profile()
        if selected:cfg.model_config_profiles=[replace(p,is_default=p.profile_id==selected.profile_id) for p in cfg.model_config_profiles];self._nov_write_config(cfg)

    def _nov_persist_model_metadata(self):
        # Existing connection/model-list callbacks may persist status, not form drafts.
        cfg=self.service.load_config();current={p.profile_id:p for p in self._model_profiles}
        cfg.model_config_profiles=[replace(p,available_models=list(current[p.profile_id].available_models),connection_status=current[p.profile_id].connection_status,connection_checked_at=current[p.profile_id].connection_checked_at) if p.profile_id in current else p for p in cfg.model_config_profiles]
        self._nov_write_config(cfg)

    def _nov_write_config(self,cfg):
        try:self.service.save_config(cfg);self._nov_saved();return True
        except Exception as exc:self._nov_save_failed(exc);return False

    def _nov_save_policy(self,key,value):
        if not getattr(self,'_nov_autosave_ready',False):return
        values=asdict(self.auth_service.get_password_policy())
        if values[key]==value:return
        try:values[key]=value;self.auth_service.update_password_policy(**values);self._nov_saved()
        except Exception as exc:self._nov_save_failed(exc)

    def _nov_save_close(self,*args):
        if not getattr(self,'_nov_autosave_ready',False):return
        try:self._save_close_choice();self._nov_saved()
        except Exception as exc:self._nov_save_failed(exc)

    def _new_about_page(self,legacy):
        page,box,head=shell('关于软件',legacy);self._nov_about_page=page;self._nov_about_columns=QBoxLayout(QBoxLayout.LeftToRight);self._nov_about_columns.setSpacing(12);box.addLayout(self._nov_about_columns)
        product=Card('VStackLens');product.box.addWidget(field('版本',label(APP_VERSION)));product.box.addWidget(field('运行方式',label('源码运行' if runtime_mode()=='python' else '本地运行')))
        self._nov_manual_path=None;self._nov_manual_button=action('打开使用说明',lambda:self._open_path_safe(self._nov_manual_path) if self._nov_manual_path else None,quiet=True);self._nov_manual_button.hide();product.box.addWidget(self._nov_manual_button);self._nov_about_columns.addWidget(product,1)
        data=Card('本地文件位置')
        for title,callback in [('报告',lambda:self._open_path_safe(Path(self.default_report_dir_input.path_value()))),('数据',lambda:self._open_path_safe(Path(self.db_path_input.path_value()).parent)),('日志',lambda:self._open_path_safe(runtime_log_path().parent))]:data.box.addWidget(action(title,callback,quiet=True))
        data.setContextMenuPolicy(Qt.CustomContextMenu)
        def menu(point):
            m=QMenu(data);m.addAction('复制日志路径',lambda:QApplication.clipboard().setText(str(runtime_log_path())));m.exec(data.mapToGlobal(point))
        data.customContextMenuRequested.connect(menu);self._nov_about_columns.addWidget(data,1);box.addStretch()
        worker=ManualLookup(self);self._nov_manual_worker=worker;worker.found.connect(self._nov_manual_found);worker.finished.connect(self._nov_manual_finished);worker.start();return page

    def _nov_manual_found(self,path):
        self._nov_manual_path=path;self._nov_manual_button.setVisible(path is not None)

    def _nov_manual_finished(self):
        worker=self.sender()
        if worker is self.__dict__.get('_nov_manual_worker'):self._nov_manual_worker=None
        if worker is not None:worker.deleteLater()

    def _nov_special_band(self,band):
        vertical=band in {'narrow','very_narrow','tiny'}
        for module, width in (("log", 440), ("upgrade", 480 if band == "wide" else 440)):
            columns = self.__dict__.get(f"_nov_{module}_columns")
            if columns is None:
                continue
            columns.setDirection(QBoxLayout.TopToBottom if vertical else QBoxLayout.LeftToRight)
            maximum = 16777215 if vertical else width
            getattr(self, f"_nov_{module}_config").setMaximumWidth(maximum)
            area = getattr(self, f"_nov_{module}_input_scroll")
            area.setMaximumWidth(maximum)
            area.setMinimumWidth(0 if vertical else width)
        if '_nov_about_columns' in self.__dict__:self._nov_about_columns.setDirection(QBoxLayout.TopToBottom if vertical else QBoxLayout.LeftToRight)
