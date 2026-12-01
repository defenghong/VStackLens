"""P-01/P-11 proposal; review before copying into the repository.

Only existing GUI controls are rearranged. No collection/scanner/worker logic
is replaced. Build the original Layout3aMixin._inspection_center_page first,
then return _new_inspection_page(legacy).

Required GUI hooks, INSIDE progress_view's original context:
  progress -> _nov_standard_progress(progress)
  completed (standard/integrated) -> _nov_standard_completed(result,
      self.stage_label.text(), self.status_label.text())
  failed -> _nov_standard_failed(self.stage_label.text(),self.status_label.text())
  connection_test_completed -> _nov_connection_feedback(result)
After worker_finished: _nov_standard_settled().
After background refresh: _nov_inspection_data_ready(result).
After batch progress and plan snapshot: _nov_batch_snapshot(snapshot),
_nov_plan_snapshot(plans,outcomes). Band changes: _nov_inspection_band(band).

Port is read-only because current _current_config fixes 443. Deep stack index 5
is a placeholder for E. Batch remains vCenter/vSAN, not invented NSX batching.
Historical batch data must arrive from existing background refresh; no new
thread or GUI query is introduced. Extra plan targets/timezone stay reachable.
"""
from __future__ import annotations
from copy import deepcopy
import sqlite3
from pathlib import Path
from PySide6.QtCore import Qt,QTime,QTimer,QRectF
from PySide6.QtGui import QColor,QPainter,QPen,QFont
from PySide6.QtWidgets import (QWidget,QFrame,QVBoxLayout,QHBoxLayout,QGridLayout,
    QBoxLayout,QStackedWidget,QScrollArea,QCheckBox,QLineEdit,QMenu,QProgressBar,
    QTableWidgetItem,QHeaderView,QApplication,QSizePolicy)
from vstacklens.desktop.ui_components import Card,TextTabs,action,label
from vstacklens.desktop.widgets import PageHeader,NoWheelComboBox,status_badge,risk_badge,ElidingLabel,STANDARD_START_LABEL
from vstacklens.desktop.layout3a import FoldSection
from vstacklens.desktop.home_page import table_for,row,table_height,clear
from vstacklens.desktop.standard_progress import CurrentPageStack, StandardStages, elapsed_text
from vstacklens.desktop.presentation import local_time,ui_text
from vstacklens.desktop.theme import COLORS, SIZES
from vstacklens.reports.customer_names import hide_rule_ids


def _body():
    w=QWidget();w.setObjectName('plainSurface');return w


def _field(title,control):
    w=_body();b=QVBoxLayout(w);b.setContentsMargins(0,0,0,0);b.setSpacing(3)
    b.addWidget(label(title,'muted'));b.addWidget(control);return w


def _text(value=''):
    w=label(value);w.setTextFormat(Qt.PlainText);w.setWordWrap(True)
    w.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred);return w


def _kv(rows):
    w=_body();g=QGridLayout(w);g.setContentsMargins(0,0,0,0);g.setHorizontalSpacing(14);g.setVerticalSpacing(5)
    for i,(k,v) in enumerate(rows):g.addWidget(label(k,'muted'),i,0,Qt.AlignTop);g.addWidget(_text(v),i,1)
    g.setColumnStretch(1,1);return w


class TaskBanner(QFrame):
    def __init__(self):
        super().__init__();self.role='success';self.setObjectName('plainSurface')
        self.box=QHBoxLayout(self);self.box.setContentsMargins(16,9,16,9);self.box.setSpacing(14)
        self.title=label('',bold=True);self.message=_text();self.box.addWidget(self.title);self.box.addWidget(self.message,1)
    def paintEvent(self,event):
        p=QPainter(self);p.fillRect(self.rect(),QColor(COLORS['surface']));p.setPen(QPen(QColor(COLORS['border_strong']),1));p.drawRect(self.rect().adjusted(0,0,-1,-1));p.fillRect(QRectF(0,0,4,self.height()),QColor(COLORS[self.role]))


class InspectionSteps(QWidget):
    def __init__(self):
        super().__init__();self.setObjectName('plainSurface');self.phase=0;self.failed=False
        b=QHBoxLayout(self);b.setContentsMargins(0,7,0,0);b.setSpacing(6);self.labels=[]
        for name in ('连接','采集资产','检查规则','生成报告'):
            w=label(name,'muted');b.addWidget(w,1);self.labels.append(w)
        self.setMinimumHeight(29)
    def set_phase(self,stage,failed=False):
        value=str(stage);self.phase=3 if any(k in value for k in ('report','deliver','success')) else 2 if any(k in value for k in ('rule','finding','scor')) else 1 if any(k in value for k in ('collect','normaliz','snapshot')) else 0;self.failed=failed
        for i,w in enumerate(self.labels):
            w.setProperty('foreground','text' if i<=self.phase else 'subtext');f=QFont(w.font());f.setBold(i==self.phase);w.setFont(f);w.style().unpolish(w);w.style().polish(w)
        self.update()
    def paintEvent(self,event):
        p=QPainter(self);width=(self.width()-18)/4
        for i in range(4):p.fillRect(QRectF(i*(width+6),0,width,3),QColor(COLORS['P1' if self.failed and i==self.phase else 'plot' if i<=self.phase else 'border_strong']))


class NovemberInspectionMixin:
    def _new_inspection_page(self, legacy):
        from vstacklens.desktop.inspection_v5 import DESCRIPTIONS, TYPES, RecentInspection, TypeCard

        page = _body()
        box = QVBoxLayout(page)
        box.setContentsMargins(24, 18, 24, 24)
        box.setSpacing(14)
        heading = PageHeader('巡检中心')
        self._v5_inspection_heading = heading
        self._v5_back = action('← 巡检中心', self._v5_return, quiet=True)
        heading.title_row.insertWidget(0, self._v5_back)
        self._v5_back.hide()
        self._v5_shortcuts = {}
        for index, title in ((2, '批量巡检'), (3, '计划巡检'), (4, '任务记录')):
            control = action(title, lambda _=False, dest=index: self._nov_inspection_tabs.setCurrentIndex(dest), quiet=True)
            heading.add_action(control)
            self._v5_shortcuts[index] = control
        box.addWidget(heading)
        self._v5_deck = _body()
        self._v5_deck_layout = QBoxLayout(QBoxLayout.LeftToRight, self._v5_deck)
        self._v5_deck_layout.setContentsMargins(0, 0, 0, 0)
        self._v5_deck_layout.setSpacing(14)
        self._v5_type_cards = []
        for index, (title, description, icon) in enumerate(zip(TYPES, DESCRIPTIONS, ('inspection_center', 'log_analysis', 'upgrade_compat'))):
            card = TypeCard(title, description, icon)
            card.selected.connect(lambda choice=index: self._v5_choose_type(choice))
            card.previous_requested.connect(lambda choice=index: self._v5_open_previous(choice))
            self._v5_deck_layout.addWidget(card, 1)
            self._v5_type_cards.append(card)
        box.addWidget(self._v5_deck)
        # Existing task routes still use these indexes. Their controls are the title shortcuts and cards.
        self._nov_inspection_tabs = TextTabs(['标准巡检', '深度巡检', '批量巡检', '计划巡检', '任务记录'], page)
        self._nov_inspection_tabs.hide()
        self._nov_tab_indexes = (1, 5, 2, 3, 6)
        self._nov_inspection_guard = False
        self._nov_history_rows = []
        self._nov_progress_seen = False
        self._nov_terminal = None
        self._v5_recent = RecentInspection(self)
        self._v5_recent_rows = []
        self._v5_type = 0
        self._nov_replace_stack_page(1, self._nov_build_standard())
        self._nov_replace_stack_page(2, self._nov_build_batch())
        self._nov_replace_stack_page(3, self._nov_build_plans())
        self.inspection_pages.addWidget(self._new_deep_page())
        self.inspection_pages.addWidget(self._nov_build_tasks())
        box.addWidget(self.inspection_pages, 1)
        self._deep_modes.hide()
        self._deep_mode_description.hide()
        self._deep_modes.currentChanged.connect(self._v5_sync_workspace)
        self._nov_standard_states.currentChanged.connect(self._v5_sync_workspace)
        self._nov_inspection_tabs.currentChanged.connect(self._nov_tab_selected)
        self.inspection_pages.currentChanged.connect(self._nov_stack_selected)
        self.inspection_pages.setCurrentIndex(1)
        self.product_scope_checks['vcenter'].setChecked(True)
        self.product_scope_checks['vcenter'].hide()
        for w in (self.site_input, self.report_title_input, self.product_connection_tabs, self.product_experimental_hint):
            w.hide()
        saved = self._bp_panel.settings.value("inspection/v5-type", 0)
        self._v5_choose_type(int(saved) if str(saved) in {'0', '1', '2'} else 0)
        self._nov_inspection_band(getattr(self, '_ui_band', 'wide'))
        self._nov_standard_form_changed()
        return page

    def _v5_open_previous(self, index):
        self._v5_choose_type(index)
        if index == 2 and not self._inspection_is_running():
            self._bp_panel._load_latest()

    def _v5_return(self):
        self._v5_choose_type(self._v5_type)

    def _v5_choose_type(self, index):
        if not self._inspection_is_running() or index == self._v5_type:
            self._v5_type = index
            self._bp_panel.settings.setValue("inspection/v5-type", index)
            if index:
                self._deep_modes.setCurrentIndex(index - 1)
            self._nov_inspection_tabs.setCurrentIndex(1 if index else 0)
            self.inspection_pages.setCurrentIndex(5 if index else 1)
        self._v5_sync_workspace()

    def _v5_sync_workspace(self, *_args):
        if "_v5_recent" not in self.__dict__ or self.inspection_pages.count() < 7:
            return
        from vstacklens.desktop.inspection_v5 import TYPES, change_pill

        page = self.inspection_pages.currentIndex()
        secondary = {2: "批量巡检", 3: "计划巡检", 6: "任务记录"}.get(page)
        self._v5_inspection_heading.title_label.setText(secondary or "巡检中心")
        self._v5_back.setVisible(bool(secondary))
        for control in self._v5_shortcuts.values():
            control.setVisible(not secondary)
        plans = getattr(self, "_plans", ()) or ()
        enabled_plans = sum(bool(p.get("enabled")) for p in plans)
        self._v5_shortcuts[3].setText("计划巡检" + (f" {enabled_plans}" if enabled_plans else ""))
        self._v5_deck.setVisible(not secondary)
        if page == 1:
            self._v5_type = 0
        elif page == 5:
            self._v5_type = self._deep_modes.currentIndex() + 1
        running = self._inspection_is_running()
        if self.__dict__.get('_bp_worker') is not None:
            run_type = 2
        elif self.__dict__.get('_deep_worker') is not None:
            run_type = 1
        else:
            run_type = 0
        for index, card in enumerate(self._v5_type_cards):
            current = index == self._v5_type
            if card.property("selected") != current:
                card.setProperty("selected", current)
                card.style().unpolish(card)
                card.style().polish(card)
            card.setEnabled(not running or index == run_type)
            previous = next((r for r in self._v5_recent_rows if r["kind"] == TYPES[index] and
                             (index != 0 or r["ok"])), None)
            if running and index == run_type:
                progress = self._v5_live_percent() if index == 0 else self._bp_panel.progress.value() if index == 2 else self._deep_progress.value()
                card.last.setText("进行中" + (f" · {progress}%" if progress >= 0 and index != 1 else ""))
                change_pill(card.result, "运行中", "success")
            elif current and index == 0 and self._nov_terminal and self._nov_standard_states.currentIndex() == 2:
                self._v5_last_standard(card, previous, change_pill)
            elif previous:
                card.last.setText("上次 " + local_time(previous["stamp"], compact=True))
                count = previous["count"]
                caption = (f"{count} 类问题" if count else "未发现问题") if index == 0 and count is not None else previous["status"]
                change_pill(card.result, caption, previous["tone"])
            else:
                card.last.setText("本环境尚未做过")
                change_pill(card.result, "—", "neutral")
        is_form = page == 1 and self._nov_standard_states.currentIndex() == 0 or (
            page == 5 and ((self._v5_type == 1 and not self._deep_form.isHidden()) or
                           (self._v5_type == 2 and self._bp_panel.results.isHidden())))
        if is_form and not running:
            holder = self.inspection_pages.currentWidget().widget()
            layout = holder.layout()
            if layout.indexOf(self._v5_recent) < 0:
                if page == 1:
                    layout.insertWidget(layout.count() - 1, self._v5_recent, 1)
                else:
                    layout.addWidget(self._v5_recent)
        self._v5_recent.setVisible(bool(is_form and not running))

    def _v5_last_standard(self, card, previous, change_pill):
        model = getattr(self, "_home_data", {})
        if model.get("run_id") == getattr(self._nov_terminal, "run_id", None):
            caliber = model.get("caliber") or {}
            count = caliber.get("problem_count")
            card.last.setText("上次 " + local_time(model.get("timestamp") or (previous or {}).get("stamp"), compact=True))
            caption = f"{count} 类问题" if count else "未发现问题" if count == 0 else "完成"
            role = "P1" if (caliber.get("counts") or {}).get("P1") else "P2" if count else "neutral"
            change_pill(card.result, caption, role)

    def _v5_live_percent(self):
        return self._nov_run_progress.value()

    def _nov_replace_stack_page(self,index,new):
        old=self.inspection_pages.widget(index);self.inspection_pages.removeWidget(old);self.inspection_pages.insertWidget(index,new);old.setParent(new);old.hide()

    def _nov_tab_selected(self,index):
        if self._nov_inspection_guard:return
        self.inspection_pages.setCurrentIndex(self._nov_tab_indexes[index])
        if index==2:self._nov_populate_batch_targets()
        elif index==3:self._reload_plans()
        elif index==4:self._nov_fill_tasks()
        self._v5_sync_workspace()

    def _nov_stack_selected(self,index):
        if self._nov_inspection_guard:return
        self._nov_inspection_guard=True
        try:
            if index in (0,4):
                self.inspection_pages.setCurrentIndex(1)
                if index==4:
                    route=getattr(self,'_modern_asset_route',None)
                    if callable(route):route('products',None,getattr(self,'_product_scope_target_id',None))
            value=self.inspection_pages.currentIndex();self._nov_inspection_tabs.setCurrentIndex(self._nov_tab_indexes.index(value) if value in self._nov_tab_indexes else 0)
        finally:self._nov_inspection_guard=False
        self._v5_sync_workspace()

    def _nov_build_standard(self):
        page = QScrollArea()
        page.setWidgetResizable(True)
        page.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        body = _body()
        box = QVBoxLayout(body)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        page.setWidget(body)
        self._nov_banner = TaskBanner()
        self._nov_retry = action('再巡检一次', self._nov_show_standard_form)
        self._nov_retry.setParent(self._nov_banner)
        self._nov_retry.hide()
        self._nov_banner.hide()
        box.addWidget(self._nov_banner)
        self._nov_standard_states = CurrentPageStack()
        box.addWidget(self._nov_standard_states)
        form = _body()
        self._nov_form_columns = QBoxLayout(QBoxLayout.LeftToRight, form)
        self._nov_form_columns.setContentsMargins(0, 0, 0, 0)
        self._nov_form_columns.setSpacing(12)
        left = _body()
        lb = QVBoxLayout(left)
        lb.setContentsMargins(0, 0, 0, 0)
        lb.setSpacing(12)
        card = Card()
        g = QGridLayout()
        g.setSpacing(10)
        g.addWidget(_field('环境', self.inspection_environment_combo), 0, 0)
        g.addWidget(_field('客户名称', self.customer_input), 0, 1)
        card.box.addLayout(g)
        g.setColumnStretch(0, 1)
        g.setColumnStretch(1, 1)
        self.inspection_environment_combo.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        g = QGridLayout()
        g.setSpacing(10)
        for i, (title,
            control) in enumerate(
                (('vCenter 地址', self.vcenter_input), ('用户名', self.username_input), ('密码', self.password_input))):
            g.addWidget(_field(title, control), 0, i)
            g.setColumnStretch(i, 1)
        self.vcenter_input.setReadOnly(True)
        self.customer_input.setReadOnly(False)
        card.box.addLayout(g)
        test = QHBoxLayout()
        test.addWidget(self.connection_test_button)
        self._nov_connection_state = status_badge('unknown', '未测试')
        self._nov_connection_state.setObjectName("connectionResult")
        self._nov_connection_state.setMinimumHeight(22)
        self._nov_connection_state.setWordWrap(True)
        test.addWidget(self._nov_connection_state, alignment=Qt.AlignVCenter)
        test.addStretch(1)
        card.box.addLayout(test)
        lb.addWidget(card)
        configuration = card
        products = QHBoxLayout()
        credentials = []
        self._nov_product_cards = {}
        self._nov_product_choices = {}
        for product in ('nsx','avi'):
            card = Card()
            card.setObjectName('subtleCard')
            card.setFixedHeight(62)
            head = QHBoxLayout()
            check = self.product_scope_checks[product]
            check.setText("")
            check.setAccessibleName(product.upper())
            check.setProperty("productSwitch", True)
            head.addWidget(check, alignment=Qt.AlignVCenter)
            identity = QVBoxLayout()
            identity.setSpacing(1)
            identity.addWidget(label(product.upper(), bold=True))
            summary = ElidingLabel("", plain_text=True)
            summary.setObjectName("mutedText")
            identity.addWidget(summary)
            head.addLayout(identity, 1)
            pick = action("", lambda _=False, p=product: self._nov_product_menu(p), quiet=True)
            head.addWidget(pick, alignment=Qt.AlignVCenter)
            card.box.addLayout(head)
            inner = Card(product.upper() + " 账号")
            inner.setObjectName("subtleCard")
            g = QGridLayout()
            g.setContentsMargins(0, 0, 0, 0)
            g.setSpacing(10)
            fields = self._product_forms[product]
            fields["address"].setPlaceholderText("从环境档案带入")
            for i, (title, key) in enumerate((('地址', 'address'), ('用户名', 'username'), ('密码', 'password'))):
                g.addWidget(_field(title, fields[key]), 0, i)
                g.setColumnStretch(i, 1)
            fields['password'].setPlaceholderText('')
            if product == 'avi':
                g.addWidget(_field('租户', fields['tenant']), 1, 0, 1, 3)
            inner.box.addLayout(g)
            credentials.append(inner)
            inner.setVisible(check.isChecked())
            self._nov_product_cards[product] = (card, inner, pick, summary)
            for field in ("address", "username"):
                fields[field].textChanged.connect(lambda _text, p=product: self._nov_update_product_summary(p))
            check.toggled.connect(lambda checked, p=product: self._nov_product_toggled(p, checked))
            products.addWidget(card, 1)
        configuration.box.addLayout(products)
        for credential_card in credentials:
            configuration.box.addWidget(credential_card)
        more = _body()
        grid = QGridLayout(more)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(10)
        self._nov_port_display = label('—')
        grid.addWidget(_field('HTTPS 端口', self._nov_port_display), 0, 0)
        output = _body()
        out = QHBoxLayout(output)
        out.setContentsMargins(0, 0, 0, 0)
        out.addWidget(self.report_dir_input, 1)
        out.addWidget(action('选择目录', self._choose_report_dir))
        grid.addWidget(_field('输出目录', output), 0, 1)
        grid.setColumnStretch(1, 1)
        self._v5_more = FoldSection('更多设置', more)
        configuration.box.addWidget(self._v5_more)
        lb.addStretch()
        self._nov_form_columns.addWidget(left, 2)
        right = _body()
        rb = QVBoxLayout(right)
        rb.setContentsMargins(0, 0, 0, 0)
        rb.setSpacing(12)
        summary = Card('本次巡检')
        self._nov_summary_fields = QVBoxLayout()
        summary.box.addLayout(self._nov_summary_fields)
        self.start_button.setText(STANDARD_START_LABEL)
        self.start_button.setFixedHeight(44)
        summary.box.addWidget(self.start_button)
        rb.addWidget(summary)
        last = Card('上次巡检')
        self._nov_last_fields = QVBoxLayout()
        last.box.addLayout(self._nov_last_fields)
        last.box.addWidget(action('打开报告', self._show_latest_standard_report, quiet=True), alignment=Qt.AlignLeft)
        rb.addWidget(last)
        last.hide()
        rb.addStretch()
        self._nov_form_columns.addWidget(right, 1)
        self._nov_standard_states.addWidget(form)
        running_page = _body()
        running_page.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        running_box = QVBoxLayout(running_page)
        running_box.setContentsMargins(0, 0, 0, 0)
        running_box.setSpacing(14)
        running = Card()
        running.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        running_box.addWidget(running)
        running.box.setAlignment(Qt.AlignTop)
        run_head = QHBoxLayout()
        self._nov_running_name = label('', 'card')
        self._nov_running_name.setMinimumWidth(0)
        self._nov_running_name.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        run_identity = QVBoxLayout()
        run_identity.addWidget(self._nov_running_name)
        run_head.addLayout(run_identity, 1)
        self._nov_running_meta = label("", "muted")
        self._nov_running_meta.setWordWrap(True)
        run_identity.addWidget(self._nov_running_meta)
        run_head.addWidget(self.cancel_inspection_button)
        running.box.addLayout(run_head)
        self._nov_steps = StandardStages()
        self._nov_steps.setParent(running)
        self._nov_steps.hide()
        from vstacklens.desktop.inspection_v5 import StepTrack
        self._v5_steps = StepTrack()
        running.box.addWidget(self._v5_steps)
        self._nov_run_progress = QProgressBar()
        self._nov_run_progress.setTextVisible(False)
        self._nov_run_progress.setFixedHeight(12)
        step = QHBoxLayout()
        self._nov_recent_steps = _text()
        self._v5_progress_text = label("", bold=True)
        step.addWidget(self._nov_recent_steps, 1)
        step.addWidget(self._v5_progress_text)
        running.box.addLayout(step)
        running.box.addWidget(self._nov_run_progress)
        self._nov_running_table = table_for(self, ['产品', '进度', '当前'])
        self._nov_running_table.setProperty("measureCellWidgets", True)
        header = self._nov_running_table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        self._nov_running_table.setParent(running)
        self._nov_running_table.hide()
        self._v5_products = _body()
        product_row = QHBoxLayout(self._v5_products)
        product_row.setContentsMargins(0,0,0,0)
        self._v5_product_views = {}
        for key, title in (("vcenter","vCenter"),("nsx","NSX"),("avi","AVI")):
            card = Card()
            card.setObjectName("subtleCard")
            line = QHBoxLayout()
            details = QVBoxLayout()
            details.addWidget(label(title, "card"))
            text = _text()
            details.addWidget(text)
            line.addLayout(details, 1)
            percent = label("—", "muted")
            line.addWidget(percent)
            card.box.addLayout(line)
            product_row.addWidget(card, 1)
            self._v5_product_views[key] = card, text, percent
        running.box.addWidget(self._v5_products)

        self._nov_running_timer = QTimer(self)
        self._nov_running_timer.setInterval(1000)
        self._nov_running_timer.timeout.connect(self._nov_update_running_meta)
        self._nov_standard_states.addWidget(running_page)
        result = _body()
        result_box = QVBoxLayout(result)
        result_box.setContentsMargins(0, 0, 0, 0)
        result_box.setSpacing(12)
        card = Card()
        card.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        numbers_body = _body()
        numbers_body.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        self._nov_result_numbers = QHBoxLayout(numbers_body)
        self._nov_result_numbers.setContentsMargins(0, 0, 0, 0)
        self._nov_result_numbers.setSpacing(22)
        self._nov_result_buttons_body = _body()
        buttons = QHBoxLayout(self._nov_result_buttons_body)
        buttons.setContentsMargins(0, 0, 0, 0)
        self._nov_report_buttons = {}
        for key,original in {'PDF':self.open_pdf_button,'Word':self.open_word_button,'HTML':self.open_report_button,
            '目录':self.open_dir_button}.items():
            button = action('打开 ' + key, lambda _=False, b=original: b.click(), primary=key == 'PDF')
            buttons.addWidget(button)
            self._nov_report_buttons[key] = button
        self._nov_result_row = QBoxLayout(QBoxLayout.LeftToRight)
        self._nov_result_row.setSpacing(16)
        self._nov_result_row.addWidget(numbers_body, 1)
        self._nov_result_row.addWidget(self._nov_result_buttons_body)
        result_title = QBoxLayout(QBoxLayout.LeftToRight)
        self._v5_result_title = result_title
        self._v5_result_name = _text()
        self._v5_result_name.setProperty("uiRole", "detail")
        result_title.addWidget(self._v5_result_name, 1)
        result_title.addWidget(self._nov_result_buttons_body)
        self._nov_result_row.removeWidget(self._nov_result_buttons_body)
        card.box.addLayout(result_title)
        card.box.addLayout(self._nov_result_row)
        self._nov_result_card = card
        result_box.addWidget(card)
        self._nov_completion_content = QVBoxLayout()
        self._nov_completion_content.setSpacing(12)
        result_box.addLayout(self._nov_completion_content)
        self._nov_next_step = Card('下一步')
        n = QHBoxLayout()
        n.addWidget(action('修改连接资料', self._nov_show_standard_form, primary=True))
        self._nov_diagnostic_open = action('打开连接诊断报告', lambda: self.open_report_button.click())
        n.addWidget(self._nov_diagnostic_open)
        n.addWidget(action('复制诊断信息', self._copy_connection_diagnostic))
        n.addStretch()
        self._nov_next_step.box.addLayout(n)
        result_box.addWidget(self._nov_next_step)
        self._v5_next = _body()
        next_actions = QHBoxLayout(self._v5_next)
        next_actions.setContentsMargins(0,0,0,0)
        next_actions.addWidget(self._nov_retry)
        self._nov_retry.show()
        next_actions.addWidget(action("接着做最佳实践巡检", lambda: self._v5_choose_type(2)))
        next_actions.addStretch()
        result_box.addWidget(self._v5_next)
        result_box.addStretch()
        self._nov_standard_states.addWidget(result)
        from PySide6.QtWidgets import QTextEdit
        logs = _body()
        log_box = QVBoxLayout(logs)
        log_box.setContentsMargins(0, 0, 0, 0)
        self._nov_run_log = QTextEdit()
        self._nov_run_log.setReadOnly(True)
        font = QFont('Consolas')
        font.setPixelSize(13)
        self._nov_run_log.setFont(font)
        self._nov_run_log.setMinimumHeight(150)
        log_box.addWidget(self._nov_run_log)
        log_box.addWidget(
            action('复制运行记录', lambda: QApplication.clipboard().setText(self._nov_run_log.toPlainText()), quiet=True),
            alignment=Qt.AlignRight)
        self._nov_logs_fold = FoldSection('运行记录', logs)
        self._nov_logs_fold.hide()
        box.addWidget(self._nov_logs_fold)
        fill = QWidget(body)
        fill.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Expanding)
        box.addWidget(fill)
        self._nov_standard_states.currentChanged.connect(lambda index: fill.setVisible(index != 1))
        self._v5_running_bottom = QBoxLayout(QBoxLayout.LeftToRight)
        self._v5_running_bottom.setSpacing(14)
        running_box.addLayout(self._v5_running_bottom, 1)
        run_log = Card("运行记录")
        self._v5_run_log_card = run_log
        self._v5_fold_log_box = log_box
        run_log.header.addWidget(action("复制", lambda: QApplication.clipboard().setText(self._nov_run_log.toPlainText())))
        run_log.box.addWidget(self._nov_run_log, 1)
        self._v5_running_bottom.addWidget(run_log, 7)
        self._v5_run_side = _body()
        data_column = QVBoxLayout(self._v5_run_side)
        data_column.setContentsMargins(0,0,0,0)
        self._v5_collected = Card("已采集")
        data_column.addWidget(self._v5_collected, 2)
        counters = QGridLayout()
        from vstacklens.desktop.inspection_v5 import COUNT_TITLES
        self._v5_count_labels = {}
        for i, name in enumerate(COUNT_TITLES):
            pair = QVBoxLayout()
            pair.addWidget(label(name, "muted"))
            count = label("—", "stat")
            self._v5_count_labels[name] = count
            pair.addWidget(count)
            counters.addLayout(pair, i//3, i%3)
        self._v5_collected.box.addLayout(counters)
        self._v5_collected.box.addStretch(1)
        self._v5_collected.hide()
        self._v5_previous = Card("和上次对照")
        previous_fields = QGridLayout()
        previous_fields.setHorizontalSpacing(20)
        self._v5_previous_fields = {}
        for index, title in enumerate(("上次", "上次用时", "预计还需")):
            caption = label(title, "muted")
            value = ElidingLabel("", plain_text=True)
            value.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
            previous_fields.addWidget(caption, index, 0, Qt.AlignVCenter)
            previous_fields.addWidget(value, index, 1, Qt.AlignVCenter)
            self._v5_previous_fields[title] = caption, value
        previous_fields.setColumnStretch(1, 1)
        self._v5_previous.box.addLayout(previous_fields)
        self._v5_previous.box.addStretch(1)
        data_column.addWidget(self._v5_previous, 1)
        self._v5_previous.hide()
        self._v5_running_bottom.addWidget(self._v5_run_side, 5)
        for control in (self.customer_input, self.vcenter_input, self.report_title_input):
            control.textChanged.connect(self._nov_standard_form_changed)
        for control in (self.vcenter_input, self.username_input, self.password_input):
            control.textChanged.connect(self._nov_connection_input_changed)
        self.inspection_environment_combo.currentIndexChanged.connect(self._nov_standard_form_changed)
        return page

    def _nov_safe_text(self,value):
        from vstacklens.application.connection_probe import redact_sensitive
        secrets=[self.password_input.text()]+[f['password'].text() for f in self._product_forms.values()]
        return hide_rule_ids(ui_text(redact_sensitive(str(value or ''),*secrets)))

    def _nov_standard_form_changed(self, *args):
        from vstacklens.application.connection_probe import normalize_vcenter_address
        from vstacklens.application.report_names import environment_display_name

        if not hasattr(self, "_nov_summary_fields"):
            return
        selected = self.inspection_environment_combo.currentData()
        env = next((e for e in getattr(self, "_environment_archives", []) if e.environment_id == selected), None)
        name = environment_display_name(env.name, env.address) if env else "—"
        try:
            port = normalize_vcenter_address(self.vcenter_input.text(), getattr(env, "port", 443)).port
        except ValueError:
            port = getattr(env, "port", None)
        self._nov_port_display.setText(str(port) if port is not None else "—")
        products = ["vCenter / vSAN"]
        products.extend(product.upper() for product in ("nsx", "avi") if self.product_scope_checks[product].isChecked())
        clear(self._nov_summary_fields)
        from vstacklens.desktop.inspection_v5 import elapsed_text, pill
        previous = next((row for row in getattr(self, '_v5_recent_rows', ()) if row['kind'] == '标准巡检' and row['ok']), None)
        estimate = [('预计', '约 ' + elapsed_text(previous['elapsed']))] if previous and previous['elapsed'] is not None else []
        self._nov_summary_fields.addWidget(_kv([
            ("类型", "标准巡检"),
            ("范围", " + ".join(products)),
            ("报告名", self.report_title_input.text()), *estimate,
        ]))
        formats = QHBoxLayout()
        formats.addWidget(label("格式", "muted"))
        for kind in ("PDF", "Word", "HTML"):
            formats.addWidget(pill(kind))
        formats.addStretch()
        self._nov_summary_fields.addLayout(formats)
        more = getattr(self, "_v5_more", None)
        if more is not None:
            port = self._nov_port_display.text()
            path = self.report_dir_input.path_value()
            summary = f"更多设置（端口 {port}" + (f" · 输出目录 {path}" if path else "") + "）"
            more.title = summary
            more.toggle.setToolTip(summary)
            more.toggle.setText(("› " if more.body.isHidden() else "↓ ") + more.toggle.fontMetrics().elidedText(summary, Qt.ElideRight, 430))
        clear(self._nov_last_fields)
        model = getattr(self, "_home_data", {})
        if model.get("has_data") and model.get("environment_id") == getattr(env, "environment_id", None):
            value = model.get("health_label", "资料不足")
            count = model.get("caliber", {}).get("problem_count")
            if count is not None:
                value += f" {count} 类问题"
            self._nov_last_fields.addWidget(_kv([
                ("时间", local_time(model.get("timestamp", ""))[5:]), ("结论", value),
            ]))
        else:
            self._nov_last_fields.addWidget(label("未巡检", "muted"))
        deep_idle = all(self.__dict__.get(name) is None for name in ("_deep_worker", "_bp_worker"))
        modes = self.__dict__.get("_deep_modes")
        if modes is not None:
            modes.setEnabled(deep_idle)
        if not self._running:
            self.start_button.setEnabled(env is not None and not self._batch_closing and deep_idle)
        self._nov_running_name.setText(" + ".join([name, *products[1:]]))
        self._nov_standard_states.updateGeometry()

    def _nov_sync_product_cards(self):
        env_id = self.inspection_environment_combo.currentData()
        for product, (_, body, pick, _) in getattr(self, "_nov_product_cards", {}).items():
            candidates = self._nov_product_candidates(product, env_id)
            fields = self._product_forms[product]
            listing = fields["targets"]
            current = listing.currentItem()
            selected = current.data(Qt.UserRole) if current else None
            key = (env_id, product)
            eligible = {target.target_id for target in candidates}
            for index in range(listing.count()):
                item = listing.item(index)
                if item.data(Qt.UserRole) not in eligible:
                    item.setCheckState(Qt.Unchecked)
            if selected not in eligible:
                chosen = next((t for t in candidates if t.target_id == self._nov_product_choices.get(key)), None)
                if chosen is None and len(candidates) == 1:
                    chosen = candidates[0]
                if chosen:
                    self._nov_choose_product(
                        product, chosen.target_id, check=self.product_scope_checks[product].isChecked()
                    )
                else:
                    listing.setCurrentItem(None)
            checked = self.product_scope_checks[product].isChecked()
            self._nov_update_product_summary(product, candidates)
            body.setVisible(checked)
        self.product_experimental_hint.hide()
        self._nov_standard_form_changed()

    def _nov_update_product_summary(self, product, candidates=None):
        _, _, pick, summary = self._nov_product_cards[product]
        fields = self._product_forms[product]
        if candidates is None:
            candidates = self._nov_product_candidates(product, self.inspection_environment_combo.currentData())
        current = fields["targets"].currentItem()
        target = next((item for item in candidates if current and item.target_id == current.data(Qt.UserRole)), None)
        address = fields["address"].text().strip() if target else ""
        username = fields["username"].text().strip() if target else ""
        identity = " · ".join(part for part in (address, username) if part)
        summary.setText(identity or ("未选择目标" if candidates else "未登记"))
        pick.setText("选择目标" if candidates else "登记 " + product.upper())

    def _nov_product_candidates(self, product, env_id):
        from vstacklens.products.model import belongs_to_environment
        archive = next((e for e in self._environment_archives if e.environment_id == env_id), None)
        return [
            target for target in self._product_targets
            if target.enabled and target.product == product and belongs_to_environment(target, archive)
        ]

    def _nov_product_menu(self, product):
        candidates = self._nov_product_candidates(product, self.inspection_environment_combo.currentData())
        if not candidates:
            self._open_product_registration(product)
            return
        control = self._nov_product_cards[product][2]
        menu = QMenu(control)
        for target in candidates:
            menu.addAction(
                target.name + " · " + target.address,
                lambda _checked=False, key=target.target_id: self._nov_choose_product(product, key),
            )
        menu.exec(control.mapToGlobal(control.rect().bottomLeft()))

    def _nov_choose_product(self,product,target_id,check=True):
        widget=self._product_forms[product]['targets'];chosen=None
        for i in range(widget.count()):
            item=widget.item(i)
            if item.data(Qt.UserRole)==target_id:chosen=item
            elif check:item.setCheckState(Qt.Unchecked)
        if chosen:
            widget.setCurrentItem(chosen)
            if check:chosen.setCheckState(Qt.Checked)
            self._nov_product_choices[(self.inspection_environment_combo.currentData(),product)]=target_id
        self._nov_update_product_summary(product)

    def _nov_product_toggled(self,product,checked):
        if not self.product_scope_checks['vcenter'].isChecked():
            self.product_scope_checks['vcenter'].setChecked(True)
        self._nov_product_cards[product][1].setVisible(checked)
        if checked:
            current=self._product_forms[product]['targets'].currentItem()
            if current:
                self._nov_choose_product(product, current.data(Qt.UserRole))
        self._nov_sync_product_cards()
        self._update_report_name_preview()

    def _nov_connection_feedback(self,result):
        if not hasattr(self,'_nov_connection_state'):return
        good = bool(result.get("ok"))
        if good:
            version = result.get("version")
            message = f"已连通 · vCenter {version}" if version else "已连通"
        else:
            message = (result.get("diagnostic") or {}).get("message") or result.get("message") or "连接失败"
        badge = self._nov_connection_state
        badge.setText("● " + self._nov_safe_text(message))
        badge.setProperty("status", "success" if good else "failed")
        badge.style().unpolish(badge)
        badge.style().polish(badge)

    def _nov_update_running_meta(self):
        if not self._nov_progress_seen:
            self._nov_running_timer.stop()
            return
        percent = self._nov_run_progress.value()
        stage = self.__dict__.get("_nov_current_step", "正在准备巡检")
        elapsed = elapsed_text(self._nov_steps.elapsed())
        products = " + ".join(["vCenter", *(p.upper() for p in ("nsx","avi") if self.product_scope_checks[p].isChecked())])
        self._nov_running_meta.setText(f"{products} · 已用 {elapsed} · 只读采集，不会修改环境")
        self._v5_progress_text.setText(f"{percent}%")
        previous = next((entry for entry in self._v5_recent_rows if entry["kind"] == "标准巡检" and entry["ok"]), None)
        self._v5_previous.setVisible(previous is not None)
        if previous:
            values = {"上次": f"{local_time(previous['stamp'], compact=True)} · {previous['status']}"}
            if previous["elapsed"] is not None:
                values["上次用时"] = elapsed_text(previous["elapsed"])
                remaining = previous["elapsed"] - self._nov_steps.elapsed()
                if remaining > 0:
                    values["预计还需"] = elapsed_text(remaining)
            for key, (caption, value) in self._v5_previous_fields.items():
                value.setText(values.get(key, ""))
                caption.setVisible(key in values)
                value.setVisible(key in values)

    def _nov_connection_input_changed(self):
        self._connection_input_revision = self.__dict__.get("_connection_input_revision", 0) + 1
        if self._running:
            return
        self._nov_connection_state.setText("未测试")
        self._nov_connection_state.setProperty("status", "unknown")
        self._nov_connection_state.style().unpolish(self._nov_connection_state)
        self._nov_connection_state.style().polish(self._nov_connection_state)
        if self.__dict__.get("_connection_test_revision") is not None:
            self.stage_label.setText("等待测试连接")
            self.status_label.setText("连接资料已变化，请重新测试。")
            self._last_connection_diagnostic = ""
            self.copy_diagnostic_button.setEnabled(False)
            views = self.__dict__.get("_inspection_progress_views", {})
            if "vcenter" in views:
                views["vcenter"].update(
                    stage=self.stage_label.text(), status=self.status_label.text(),
                    diagnostic="", copy_enabled=False,
                )

    def _nov_standard_progress(self, progress):
        if not hasattr(self, "_nov_standard_states") or not (self._running or self.worker is not None):
            return
        if not self._nov_progress_seen:
            self._v5_run_log_card.box.addWidget(self._nov_run_log, 1)
            self._nov_run_log.clear()
            self._nov_product_activity = {}
            for count in self._v5_count_labels.values():
                count.setText("—")
            self._v5_collected.hide()
            self._nov_terminal = None
            if not self.__dict__.pop("_nov_progress_clock_ready", False):
                self._nov_steps.reset()
            self._nov_running_timer.start()
        self._nov_progress_seen = True
        self._nov_banner.hide()
        self._nov_standard_states.setCurrentIndex(1)
        self._nov_logs_fold.hide()
        self.cancel_inspection_button.show()
        self._nov_run_progress.setRange(0, 100)
        self._nov_run_progress.setValue(progress.percent)
        self._nov_steps.set_phase(progress.stage, str(progress.state) == "failed")
        from vstacklens.desktop.inspection_v5 import STAGE_NAMES, COUNT_STAGES, parse_stage
        raw_stage, quantity = parse_stage(progress.stage)
        if quantity is not None and raw_stage in COUNT_STAGES:
            name = COUNT_STAGES[raw_stage]
            self._v5_count_labels[name].setText(f"{quantity[0]} / {quantity[1]}")
            self._v5_collected.show()
        message = self._nov_safe_text(progress.message)
        if not any("\u4e00" <= char <= "\u9fff" for char in message):
            message = self.service._stage_label(raw_stage)
            if not any("\u4e00" <= char <= "\u9fff" for char in message):
                message = "正在处理巡检资料"
        if raw_stage in STAGE_NAMES:
            message = STAGE_NAMES[raw_stage] + (f" {quantity[0]} / {quantity[1]}" if quantity is not None else "")
        self._nov_current_step = message
        self._nov_steps.record(message)
        self._nov_recent_steps.setText(message)
        self._nov_run_log.append(self._nov_steps.events[-1][0] + "  " + message)
        if progress.error:
            self._nov_run_log.append(self._nov_safe_text(progress.error))
        products = ["vcenter"] + [p for p in ("nsx", "avi") if self.product_scope_checks[p].isChecked()]
        active = next((
            product for product in products
            if progress.stage == "collecting_" + product or progress.stage.startswith(product + ".")
        ), None)
        if active is None:
            active = "vcenter"
        if active:
            self._nov_product_activity[active] = ("处理中", message)
        table = self._nov_running_table
        table.setRowCount(0)
        for product in products:
            state, current = self._nov_product_activity.get(product, ("等待", ""))
            title = {"vcenter": "vCenter / vSAN", "nsx": "NSX", "avi": "AVI"}[product]
            index = row(table, [title, state, current])
            table.setCellWidget(index, 1, status_badge("running" if product == active else "unknown", state))
        table_height(table)
        self._v5_products.setVisible(len(products) > 1)
        self._v5_steps.set_stage(progress.stage, [product.upper() for product in products[1:]], self._nov_steps.phase)
        for key, (card, detail, percent) in self._v5_product_views.items():
            card.setVisible(key in products)
            state_value, current_value = self._nov_product_activity.get(key, ("等待", ""))
            detail.setText(current_value or state_value)
            percent.setText(f"{progress.percent}%" if key == active and key == "vcenter" else "—")
        selected = self.inspection_environment_combo.currentText()
        self._nov_running_name.setText("正在巡检 · " + (selected or self.vcenter_input.text()))
        self._nov_update_running_meta()
        self._update_global_run_chip()

    def _nov_standard_completed(self, result, stage_text=None, status_text=None):
        if not hasattr(self, "_nov_standard_states"):
            return
        self._nov_terminal = result
        self._nov_running_timer.stop()
        self._nov_steps.stop(successful=str(getattr(result, "stage", "")) == "success")
        self._nov_progress_seen = False
        self._nov_standard_states.setCurrentIndex(2)
        self._nov_banner.show()
        stage = str(getattr(result, "stage", ""))
        state = str(getattr(result, "state", ""))
        connection = stage == "connection_failed"
        title = self.stage_label.text() if stage_text is None else stage_text
        message = self.status_label.text() if status_text is None else status_text
        message = self._nov_safe_text(message)
        if connection:
            # HTML and the clipboard keep the complete diagnostic, including suggested actions.
            message = next(iter(message.splitlines()), "连接 vCenter 未成功。")
        elif state in {"completed", "success"} and getattr(result, "run_id", None):
            from datetime import datetime
            parts = [local_time(datetime.now().astimezone().isoformat(), compact=True)]
            measured = self._nov_steps.elapsed()
            if measured > 0:
                parts.append("用时 " + elapsed_text(measured))
            if message:
                parts.append(message)
            message = " · ".join(parts)
        self._nov_banner.title.setText(self._nov_safe_text(title))
        self._nov_banner.message.setText(message)
        errors = [
            str(getattr(result, key)) for key in ("html_error", "docx_error", "pdf_error", "delivery_error", "error")
            if getattr(result, key, None)
        ]
        formats = {"PDF": self.open_pdf_button, "Word": self.open_word_button, "HTML": self.open_report_button}
        if state == "cancelled" or stage == "cancelled":
            role = "border_strong"
        elif connection:
            role = "P1"
        elif state in {"completed", "success"} and not errors:
            role = "success"
        else:
            role = "P2" if any(button.isEnabled() for button in formats.values()) else "P1"
        self._nov_banner.role = role
        self._nov_banner.update()
        self._update_global_run_chip()
        for name, original in {**formats, "目录": self.open_dir_button}.items():
            proxy = self._nov_report_buttons[name]
            proxy.setEnabled(original.isEnabled())
            proxy.setVisible(original.isEnabled())
        self._nov_result_card.setVisible(not connection)
        self._v5_next.setVisible(not connection and state not in {'cancelled','failed'})
        self._v5_fold_log_box.insertWidget(0, self._nov_run_log)
        self._nov_logs_fold.setVisible(not connection)
        self._nov_next_step.setVisible(connection)
        self._nov_diagnostic_open.setEnabled(connection and self.open_report_button.isEnabled())
        for error in errors:
            self._nov_run_log.append(self._nov_safe_text(error))
        if connection:
            self._nov_run_log.append(self._nov_safe_text(getattr(self, "_last_connection_diagnostic", "")))
        self._nov_banner.setMaximumHeight(16777215 if connection else 42)
        self._v5_result_name.setText(self._nov_safe_text(getattr(result, "title", None) or self.report_title_input.text()))
        self._nov_running_timer.stop()
        self._v5_sync_workspace()
        self._nov_render_completion(getattr(self, "_home_data", {}))

    def _nov_standard_failed(self,stage_text=None,status_text=None):
        if not hasattr(self, '_nov_standard_states'):
            return
        self._nov_progress_seen = False
        self._nov_terminal = False
        self._nov_standard_states.setCurrentIndex(2)
        self._nov_banner.setMaximumHeight(16777215)
        self._nov_banner.show()
        self._nov_banner.role = 'P1'
        self._nov_banner.title.setText(
            self._nov_safe_text(stage_text if stage_text is not None else self.stage_label.text()))
        self._nov_banner.message.setText(
            self._nov_safe_text(status_text if status_text is not None else self.status_label.text()))
        self._nov_banner.update()
        clear(self._nov_result_numbers)
        clear(self._nov_completion_content)
        self._nov_completion_change_card = None
        self._nov_result_card.show()
        self._v5_next.hide()
        for button in self._nov_report_buttons.values():
            button.hide()
        if '取消' in self._nov_banner.title.text():
            self._nov_banner.role = 'border_strong'
            self._nov_banner.update()
        self._nov_result_card.hide()
        self._nov_next_step.show()
        self._nov_diagnostic_open.setEnabled(False)
        self._v5_fold_log_box.insertWidget(0, self._nov_run_log)
        self._nov_logs_fold.show()

    def _nov_standard_settled(self):
        if not hasattr(self,'_nov_standard_states'):return
        if self._nov_terminal is None and self.current_result is not None:self._nov_standard_completed(self.current_result)
        self._nov_standard_form_changed()

    def _nov_show_standard_form(self,*args):
        if not hasattr(self,'_nov_standard_states') or self._running:return
        self.current_result=None;self._nov_terminal=None;self._nov_progress_seen=False;self._nov_standard_states.setCurrentIndex(0);self._nov_banner.hide();self._nov_logs_fold.hide();self.start_button.setText(STANDARD_START_LABEL);self._nov_standard_form_changed()

    def _nov_render_completion(self, model):
        result = self._nov_terminal
        if not result:
            return
        clear(self._nov_result_numbers)
        clear(self._nov_completion_content)
        self._nov_completion_change_card = None
        if getattr(result, "stage", "") == "connection_failed":
            return
        run_id = getattr(result, "run_id", None)
        standard_id = model.get("run_id")
        matched = run_id and run_id in (standard_id, model.get("integrated_run_id"))
        if not matched and standard_id:
            matched = any(
                (check.get("values") or {}).get("legacy_run_id") == standard_id
                for module in getattr(result, "modules", []) for check in module.get("checks", [])
            )
        if not matched:
            self._nov_result_numbers.addWidget(label("资料不足", "muted"))
            return
        caliber = model.get("caliber", {})
        from vstacklens.desktop.inspection_v5 import pill
        health = model.get("health_label") or "资料不足"
        tone = {"危险":"P1","关注":"P2","正常":"success","健康":"success","存在整改事项":"P3"}.get(health,"neutral")
        conclusion = label(health, "stat", True)
        conclusion.setProperty("foreground", tone)
        self._nov_result_numbers.addWidget(conclusion)
        count = caliber.get("problem_count")
        if count is not None:
            self._nov_result_numbers.addWidget(label(f"{count} 类问题", "stat"))
        for severity in ("P1", "P2", "P3"):
            value = (caliber.get("counts") or {}).get(severity)
            if value is not None:
                self._nov_result_numbers.addWidget(pill(f"{severity} {value}", severity if value else "neutral"))
        comparison = model.get("comparison")
        if comparison:
            divider = QFrame()
            divider.setObjectName("rowDivider")
            divider.setFixedWidth(1)
            self._nov_result_numbers.addWidget(divider)
            previous = QVBoxLayout()
            stamp = local_time(comparison.get("timestamp"))[5:10] if comparison.get("timestamp") else ""
            previous.addWidget(label(f"比上次（{stamp}）" if stamp else "比上次", "muted"))
            changes = QHBoxLayout()
            for key, title, color in (("resolved", "解决", "success"), ("new", "新增", "P2"), ("worse", "变差", "P2")):
                value = comparison.get(key)
                if value is not None:
                    changes.addWidget(pill(f"{title} {value}", color if value else "neutral"))
            previous.addLayout(changes)
            self._nov_result_numbers.addLayout(previous)
        self._nov_result_numbers.addStretch()
        if hasattr(self, "home_page") and count is not None:
            priority = {"P1": 0, "P2": 1, "P3": 2}
            items = [item for item in model.get("problem_rows", ())
                     if item.get("priority") in priority and not item.get("resolved")]
            items.sort(key=lambda item: priority[item["priority"]])
            from vstacklens.desktop.inspection_v5 import affected_object_summary
            attention = dict(model, attention=[
                {"title": item["title"], "kind": item["priority"],
                 "detail": affected_object_summary(item.get("category") or {}, names=True)}
                for item in items[:5]
            ])
            self._nov_completion_content.addWidget(self.home_page.attention_card_for(attention, "优先处理", objects_on_right=True), 0, Qt.AlignTop)

    def _nov_inspection_data_ready(self,result):
        if not hasattr(self,'_nov_inspection_tabs'):return
        self._nov_history_rows = list(result.history_rows)
        from vstacklens.desktop.inspection_v5 import recent_tasks
        self._v5_recent_rows = recent_tasks(self)
        self._v5_recent.refresh(self._v5_recent_rows, result.home_view)
        self._v5_sync_workspace()
        self._nov_standard_form_changed()
        self._nov_sync_product_cards();self._nov_fill_tasks();self._nov_render_completion(result.home_view)
        if hasattr(result,'batch_snapshot') and result.batch_snapshot:self._nov_batch_snapshot(result.batch_snapshot)
        if self._nov_terminal:
            for name,original in {'PDF':self.open_pdf_button,'Word':self.open_word_button,'HTML':self.open_report_button,'目录':self.open_dir_button}.items():
                self._nov_report_buttons[name].setEnabled(original.isEnabled());self._nov_report_buttons[name].setVisible(original.isEnabled())

    def _nov_build_tasks(self):
        page = _body()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        filters = QHBoxLayout()
        self._nov_task_type = NoWheelComboBox()
        self._nov_task_type.addItem("全部类型")
        self._nov_task_search = QLineEdit()
        self._nov_task_search.setPlaceholderText("搜索任务")
        filters.addWidget(self._nov_task_type)
        filters.addWidget(self._nov_task_search, 1)
        box.addLayout(filters)
        self._nov_tasks = table_for(self, ["时间", "类型", "范围", "状态", "结论", "问题", "报告", "巡检结果"])
        self._nov_tasks.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._nov_tasks.setMinimumHeight(180)
        box.addWidget(self._nov_tasks, 1)
        self._nov_task_type.currentTextChanged.connect(self._nov_fill_tasks)
        self._nov_task_search.textChanged.connect(self._nov_fill_tasks)
        self._nov_tasks.cellDoubleClicked.connect(self._open_history_row)
        return page

    @staticmethod
    def _viewable_task(item):
        return bool(
            item and item.run_status == "success" and not getattr(item, "connection_failed", False)
            and getattr(item, "has_stored_observations", False)
        )

    def _open_history_row(self, index, _column):
        state_cell = self._nov_tasks.item(index, 3)
        if _column == 3 and state_cell is not None and state_cell.data(Qt.UserRole + 2):
            self._show_diagnostic_detail(state_cell.data(Qt.UserRole + 2))
            return
        cell = self._nov_tasks.item(index, 0)
        if cell is not None:
            self._open_historical_task(cell.data(Qt.UserRole))

    def _open_historical_task(self, run_id):
        item = next((task for task in self._nov_history_rows if task.run_id == run_id), None)
        if not self._viewable_task(item):
            return
        group = self.__dict__.get("_active_environment_group")
        if group is not None and not group.contains(run_id):
            return
        self._browse_scope = self._workbench_request_scope(self._db_path().resolve())
        self._browse_run_id = run_id
        self.go_to_module("risk_center")
        self._refresh_all_data()

    def _return_to_latest(self):
        self._browse_scope = None
        self._browse_run_id = None
        self._refresh_all_data()

    def _nov_fill_tasks(self, *args):
        if not hasattr(self, "_nov_tasks"):
            return
        search = self._nov_task_search.text().casefold()
        selected = self._nov_task_type.currentText()
        task_types = getattr(self, "_home_data", {}).get("task_types", {})
        choices = set()
        table = self._nov_tasks
        table.setRowCount(0)
        states = {"success": "完成", "cancelled": "已取消", "failed": "失败"}
        for item in self._nov_history_rows:
            kind = task_types.get(item.run_id, "标准巡检")
            choices.add(kind)
            scope = getattr(item, "environment_display_name", "") or item.vcenter or ""
            if selected not in {"全部类型", kind}:
                continue
            if search and search not in " ".join((scope, item.customer_name, item.run_id, kind)).casefold():
                continue
            caliber = item.customer_caliber or {}
            health = item.health_status or (caliber.get("health") or {}).get("label") or "资料不足"
            health = "早期巡检" if caliber.get("state") == "legacy" else ui_text(health)
            state = states.get(item.run_status, ui_text(item.run_status))
            outcome = (getattr(self, "_home_data", {}).get("task_outcomes") or {}).get(item.run_id, {}) if kind in {"计划巡检", "批量巡检"} else {}
            if outcome.get("state"):
                state = outcome["state"]
            if getattr(item, "connection_failed", False):
                state = "连接失败"
            if state in {"连接失败", "已取消"}:
                health = "—"
                caliber = {}
            count = caliber.get("problem_count")
            values = [
                local_time(item.finished_at or item.updated_at), kind, scope, state, health,
                "—" if count is None else f"{count} 类", "—", "",
            ]
            index = row(table, values, item.run_id)
            table.item(index, 0).setToolTip(item.run_id)
            if outcome.get("reason"):
                table.item(index, 3).setToolTip(ui_text(hide_rule_ids(outcome["reason"])) + "\n双击状态查看完整原因。")
                table.item(index, 3).setData(Qt.UserRole + 2, ui_text(hide_rule_ids(outcome["reason"])))
            roles = {"完成": "success", "部分完成": "warning", "已取消": "cancelled", "失败": "failed", "连接失败": "failed"}
            table.setCellWidget(index, 3, status_badge(roles.get(state, "unknown"), state))
            if self._viewable_task(item):
                table.setCellWidget(index, 7, action(
                    "查看", lambda _=False, task_id=item.run_id: self._open_historical_task(task_id), quiet=True
                ))
            formats = self._desktop_report_formats.get(item.run_id, {})
            if formats:
                table.item(index, 6).setText("")
                table.setCellWidget(index, 6, action(
                    "报告", lambda _=False, files=formats: self._open_registered_formats(files), quiet=True
                ))
        for metadata in getattr(self, "_report_metadata", {}).values():
            record = metadata.get("desktop_record", {})
            kind = record.get("kind")
            if kind not in {"deep", "bestpractice"}:
                continue
            if kind == "bestpractice":
                from vstacklens.desktop.bestpractice_ui import BEST_PRACTICE, RUN_STATES
                title = BEST_PRACTICE
                raw_state = record.get("status")
                state = RUN_STATES.get(raw_state, (raw_state or "资料不足", ""))[0]
            else:
                title = "深度巡检"
                state = record.get("status", "资料不足")
            choices.add(title)
            scope = record.get("environment_name") or ""
            if selected not in {"全部类型", title}:
                continue
            search_text = " ".join((scope, title, record.get("title") or "", record.get("run_id") or ""))
            if search and search not in search_text.casefold():
                continue
            index = row(table, [local_time(record.get("created_at")), title, scope, state, "—", "—", "—", ""])
            if kind == "deep":
                table.item(index, 0).setToolTip("关联标准任务：" + (record.get("standard_run_id") or ""))
            formats = metadata.get("desktop_formats", {})
            if formats and kind == "bestpractice":
                table.item(index, 6).setText("")
                reports = action("报告", quiet=True)
                menu = QMenu(reports)
                for fmt in ("HTML", "Word"):
                    if fmt in formats:
                        menu.addAction(f"打开 {fmt}", lambda _=False, path=formats[fmt]: self._open_path_safe(path))
                reports.setMenu(menu)
                table.setCellWidget(index, 6, reports)
            elif formats and state == "完成":
                table.item(index, 6).setText("")
                table.setCellWidget(index, 6, action(
                    "报告", lambda _=False, files=formats: self._open_registered_formats(files), quiet=True
                ))
        table.setProperty("measureCellWidgets", True)
        table.horizontalHeader().setStretchLastSection(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        items = ["全部类型"] + sorted(choices)
        control = self._nov_task_type
        if [control.itemText(i) for i in range(control.count())] != items:
            control.blockSignals(True)
            control.clear()
            control.addItems(items)
            control.setCurrentText(selected if selected in items else "全部类型")
            control.blockSignals(False)

    def _nov_build_batch(self):
        page = _body()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        toolbar = QHBoxLayout()
        self._nov_batch_all = QCheckBox('全选')
        toolbar.addWidget(self._nov_batch_all)
        toolbar.addWidget(label('客户名称', 'muted'))
        self.batch_customer_input = QLineEdit("按各环境档案的客户")
        self.batch_customer_input.setReadOnly(True)
        toolbar.addWidget(self.batch_customer_input, 1)
        # Each batch target supplies its own customer; no shared draft binding.


        toolbar.addStretch()
        self.batch_start_button.setText('开始批量巡检')
        toolbar.addWidget(self.batch_start_button)
        toolbar.addWidget(self.batch_cancel_button)
        box.addLayout(toolbar)
        box.addWidget(self.batch_error)
        self.batch_targets.setColumnCount(7)
        self.batch_targets.setHorizontalHeaderLabels(['选择', '环境', '地址', '产品', '用户名', '密码', '进度'])
        self.batch_targets.setMinimumHeight(180)
        self.batch_targets.setMaximumHeight(16777215)
        self.batch_targets.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        box.addWidget(self.batch_targets, 1)
        box.addWidget(self.batch_empty)
        self.batch_empty.setVisible(not getattr(self, '_batch_profiles', []))
        self.batch_progress.setFixedHeight(6)
        self.batch_progress.setTextVisible(False)
        box.addWidget(self.batch_progress)
        box.addWidget(self.batch_summary)
        self._nov_batch_results_fold = FoldSection('执行详情', self.batch_results)
        box.addWidget(self._nov_batch_results_fold)
        self._nov_batch_results_fold.layout().setContentsMargins(8, 6, 8, 6)
        self._nov_batch_results_fold.hide()
        self._nov_batch_all.setTristate(True)
        self._nov_batch_all.clicked.connect(self._nov_batch_select_all)
        self.batch_targets.itemChanged.connect(self._nov_batch_selection_changed)
        self.batch_targets.setContextMenuPolicy(Qt.CustomContextMenu)
        self.batch_targets.customContextMenuRequested.connect(self._nov_batch_menu)
        return page

    def _nov_sync_batch_customer(self, text):
        self.batch_customer_input.setText("按各环境档案的客户")

    def _nov_edit_shared_customer(self, text):
        self.customer_input.setText(text)
        self._customer_name_edited(text)

    def _nov_batch_select_all(self, checked):
        if not self.batch_targets.isEnabled():
            return
        blocked = self.batch_targets.blockSignals(True)
        try:
            for row in range(self.batch_targets.rowCount()):
                item = self.batch_targets.item(row, 0)
                if item is not None and item.flags() & Qt.ItemIsEnabled:
                    item.setCheckState(Qt.Checked if checked else Qt.Unchecked)
        finally:
            self.batch_targets.blockSignals(blocked)
        self._nov_batch_selection_changed()

    def _nov_batch_selection_changed(self, item=None):
        if item is not None and item.column() != 0:
            return
        eligible = [
            entry for row in range(self.batch_targets.rowCount())
            if (entry := self.batch_targets.item(row, 0)) is not None and entry.flags() & Qt.ItemIsEnabled]
        selected = sum((entry.checkState() == Qt.Checked for entry in eligible))
        state = Qt.Unchecked
        if selected:
            state = Qt.Checked if selected == len(eligible) else Qt.PartiallyChecked
        blocked = self._nov_batch_all.blockSignals(True)
        self._nov_batch_all.setCheckState(state)
        self._nov_batch_all.setEnabled(bool(eligible) and self.batch_targets.isEnabled())
        self._nov_batch_all.blockSignals(blocked)

    def _nov_populate_batch_targets(self):
        if self.batch_worker is not None and self.batch_worker.isRunning():return
        from vstacklens.desktop.layout3a import fill_table
        from vstacklens.desktop.batch_inspection import SessionUsernameInput
        self._batch_profiles=list(getattr(self,'_environment_archives',[]));fill_table(self.batch_targets,[['',e.name,e.address,'vCenter / vSAN','','','等待'] for e in self._batch_profiles])
        for r,e in enumerate(self._batch_profiles):
            item=self.batch_targets.item(r,0);item.setFlags(item.flags()|Qt.ItemIsUserCheckable);item.setCheckState(Qt.Unchecked);item.setData(Qt.UserRole,e.environment_id)
            if not e.enabled:item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
            username=SessionUsernameInput(e.username);password=QLineEdit();password.setEchoMode(QLineEdit.Password);self.batch_targets.setCellWidget(r,4,username);self.batch_targets.setCellWidget(r,5,password)
        self._nov_batch_targets_ready()
        self.batch_empty.setVisible(not self._batch_profiles)

    def _nov_batch_targets_ready(self):
        if not hasattr(self, '_nov_batch_all'):
            return
        self.batch_targets.setColumnCount(7)
        self.batch_targets.setHorizontalHeaderLabels(['选择', '环境', '地址', '产品', '用户名', '密码', '进度'])
        self.batch_targets.setMinimumHeight(180)
        self.batch_targets.setMaximumHeight(16777215)
        for r, e in enumerate(getattr(self, '_batch_profiles', [])):
            self.batch_targets.item(r, 1).setText(e.name)
            self.batch_targets.item(r, 1).setToolTip(e.customer_name + ' / ' + e.name + ' · ' + e.address)
            self.batch_targets.setItem(r, 3, QTableWidgetItem('vCenter / vSAN'))
            self.batch_targets.setItem(r, 6, QTableWidgetItem('等待'))
            self.batch_targets.setCellWidget(r, 6, status_badge('unknown', '等待'))
        self.batch_start_button.setEnabled(bool(self._batch_profiles))
        self.batch_targets.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.batch_targets.horizontalHeader().setSectionResizeMode(0, QHeaderView.Fixed)
        header = self.batch_targets.horizontalHeader()
        self.batch_targets.setColumnWidth(0, max(64,
            header.fontMetrics().horizontalAdvance('选择') + 2 * SIZES['cell_padding']))
        header.setSectionResizeMode(4, QHeaderView.Interactive)
        names = [self.batch_targets.cellWidget(r, 4).text() for r in range(self.batch_targets.rowCount())]
        width = max((self.batch_targets.fontMetrics().horizontalAdvance(name) + 40 for name in names), default=220)
        self.batch_targets.setColumnWidth(4, min(320, max(220, width)))
        self.batch_targets.resizeRowsToContents()
        self._nov_batch_selection_changed()

    def _nov_batch_snapshot(self, snapshot):
        if not hasattr(self, '_nov_batch_all'):
            return
        self._nov_batch_selection_changed()
        self._nov_batch_results_fold.show()
        by_id = {
            i['target']['environment_id']: i for i in snapshot.get('items', [])
            if i.get('target', {}).get('environment_id')}
        from vstacklens.desktop.batch_inspection import LABELS
        for r, e in enumerate(getattr(self, '_batch_profiles', [])):
            item = by_id.get(e.environment_id)
            if not item:
                continue
            state = item.get('state', 'unknown')
            caption = LABELS.get(state, '资料不足')
            self.batch_targets.setItem(r, 6, QTableWidgetItem(caption))
            self.batch_targets.setCellWidget(r, 6,
                status_badge(
                    'success' if state == 'completed' else 'failed' if state == 'failed' else 'warning'
                    if state == 'partial_failed' else 'unknown', caption))

    def _nov_batch_menu(self,point):
        menu=QMenu(self.batch_targets);menu.addAction('刷新环境',self._nov_populate_batch_targets);menu.addAction('完整目标信息',self.batch_target_information.toggle.click);menu.exec(self.batch_targets.viewport().mapToGlobal(point))

    def _nov_build_plans(self):
        page = _body()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(12)
        self._nov_plan_loading = True
        self._nov_plan_committed = None
        self._nov_plan_waiting = TaskBanner()
        self._nov_plan_waiting.role = 'P2'
        self._nov_plan_waiting.hide()
        box.addWidget(self._nov_plan_waiting)
        self._nov_plan_columns = QBoxLayout(QBoxLayout.LeftToRight)
        self._nov_plan_columns.setSpacing(12)
        left = _body()
        lb = QVBoxLayout(left)
        lb.setContentsMargins(0, 0, 0, 0)
        toolbar = QHBoxLayout()
        toolbar.addWidget(action('新建计划', self._nov_new_plan))
        toolbar.addStretch()
        lb.addLayout(toolbar)
        self.plan_list.setMinimumWidth(0)
        self.plan_list.setMinimumHeight(180)
        self.plan_list.setMaximumHeight(16777215)
        lb.addWidget(self.plan_list, 1)
        self.plan_list.show()
        self._nov_plan_columns.addWidget(left, 1)
        editor = Card()
        self._nov_plan_title = label('计划设置', 'detail')
        editor.box.addWidget(self._nov_plan_title)
        editor.box.addWidget(_field('计划名称', self.plan_name))
        self.plan_customer_input = QLineEdit("按各环境档案的客户")
        self.plan_customer_input.setReadOnly(True)
        editor.box.addWidget(_field('客户名称', self.plan_customer_input))
        self.plan_customer_input.editingFinished.connect(self._nov_commit_plan_customer)
        self.customer_input.textChanged.connect(self._nov_sync_new_plan_customer)
        grid = QGridLayout()
        grid.setSpacing(10)
        grid.addWidget(_field('频率', self.plan_frequency), 0, 0)
        grid.addWidget(_field('时间', self.plan_time), 0, 1)
        days = _body()
        day_box = QHBoxLayout(days)
        day_box.setContentsMargins(0, 0, 0, 0)
        day_box.setSpacing(3)
        for check in self.plan_weekdays:
            day_box.addWidget(check)
        grid.addWidget(_field('星期', days), 1, 0, 1, 2)
        self._nov_plan_env = NoWheelComboBox()
        grid.addWidget(_field('环境', self._nov_plan_env), 2, 0, 1, 2)
        self._nov_plan_user = QLineEdit()
        self._nov_plan_password = QLineEdit()
        self._nov_plan_password.setEchoMode(QLineEdit.Password)
        self._nov_plan_password.setPlaceholderText('输入后授权')
        grid.addWidget(_field('用户名', self._nov_plan_user), 3, 0)
        grid.addWidget(_field('密码', self._nov_plan_password), 3, 1)
        editor.box.addLayout(grid)
        extra = _body()
        extra_box = QVBoxLayout(extra)
        extra_box.setContentsMargins(0, 0, 0, 0)
        extra_box.addWidget(_field('时区', self.plan_zone))
        extra_box.addWidget(self.plan_enabled)
        self.plan_targets.setMinimumHeight(120)
        self.plan_targets.setMaximumHeight(240)
        extra_box.addWidget(self.plan_targets)
        editor.box.addWidget(FoldSection('更多目标与设置', extra))
        editor.box.addWidget(label('只在软件运行时执行，错过不补跑。', 'muted'))
        self._nov_plan_report_dir = label('')
        self._nov_plan_report_dir.setWordWrap(True)
        editor.box.addWidget(self._nov_plan_report_dir)
        actions = QHBoxLayout()
        self._nov_authorize_button = action('授权', self._nov_authorize, primary=True)
        self._nov_authorize_button.setEnabled(False)
        actions.addWidget(self._nov_authorize_button)
        self._nov_disable_button = action('停用', self._nov_toggle_selected_plan)
        actions.addWidget(self._nov_disable_button)
        self._nov_delete_button = action('删除', self._nov_delete_plan)
        actions.addWidget(self._nov_delete_button)
        self._nov_delete_button.setEnabled(False)
        self.plan_list.itemSelectionChanged.connect(lambda: self._nov_delete_button.setEnabled(bool(self._selected_plan_id())))
        actions.addStretch()
        editor.box.addLayout(actions)
        self._nov_plan_saved = label('', 'muted')
        self._nov_plan_saved.setProperty('foreground', 'success')
        editor.box.addWidget(self._nov_plan_saved)
        self._nov_plan_feedback_timer = QTimer(self)
        self._nov_plan_feedback_timer.setSingleShot(True)
        self._nov_plan_feedback_timer.timeout.connect(self._nov_plan_saved.clear)
        editor.box.addWidget(self.plan_editor_status)
        self.plan_editor_status.hide()
        self._nov_plan_scroll = QScrollArea()
        self._nov_plan_scroll.setWidgetResizable(True)
        self._nov_plan_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self._nov_plan_scroll.setWidget(editor)
        self._nov_plan_columns.addWidget(self._nov_plan_scroll, 1)
        box.addLayout(self._nov_plan_columns, 1)
        self._nov_plan_results_fold = FoldSection('最近结果', self.plan_results)
        self._nov_plan_results_fold.hide()
        box.addWidget(self._nov_plan_results_fold)
        self.plan_save_button.hide()
        self.plan_authorize_button.hide()
        self.plan_consent.hide()
        self.plan_list.currentCellChanged.connect(self._nov_plan_selected)
        self.plan_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.plan_list.customContextMenuRequested.connect(self._nov_plan_menu)
        self.plan_name.editingFinished.connect(lambda: self._nov_plan_autosave('name'))
        self.plan_frequency.activated.connect(lambda: self._nov_plan_autosave('frequency'))
        self.plan_time.editingFinished.connect(lambda: self._nov_plan_autosave('local_time'))
        self.plan_zone.activated.connect(lambda: self._nov_plan_autosave('timezone'))
        self.plan_zone.lineEdit().editingFinished.connect(lambda: self._nov_plan_autosave('timezone'))
        self.plan_enabled.toggled.connect(lambda: self._nov_plan_autosave('enabled'))
        for check in self.plan_weekdays:
            check.clicked.connect(lambda: self._nov_plan_autosave('weekdays'))
        self.plan_targets.itemChanged.connect(self._nov_plan_target_changed)
        self._nov_plan_env.activated.connect(self._nov_plan_environment_changed)
        self._nov_plan_user.textEdited.connect(lambda text: self._nov_plan_credential_changed(3, text))
        self._nov_plan_password.textEdited.connect(lambda text: self._nov_plan_credential_changed(4, text))
        self._nov_plan_loading = False
        return page

    def _nov_plan_defaults(self):
        return {
            "name": "", "frequency": "daily", "weekdays": [0], "local_time": "09:00",
            "timezone": "Asia/Shanghai", "enabled": True, "environment_ids": [],
            "customer_name": None,
        }

    @staticmethod
    def _nov_saved_plan_customer(plan):
        return "按各环境档案的客户"

    def _nov_sync_new_plan_customer(self, text):
        if self._nov_plan_loading or self._edit_plan_id:
            return
        self.plan_customer_input.setText("按各环境档案的客户")
        if self._nov_plan_committed is not None:
            self._nov_plan_committed["customer_name"] = None

    def _nov_commit_plan_customer(self):
        if self._nov_plan_loading or not self.plan_customer_input.isModified():
            return
        text = self.plan_customer_input.text().strip()
        self._nov_plan_autosave("customer_name")
        self._nov_edit_shared_customer(text)
        self._save_customer_preference()
        self.plan_customer_input.setModified(False)

    def _nov_populate_plan_targets(self, selected):
        from vstacklens.desktop.layout3a import fill_table
        self._plan_profiles = list(getattr(self, '_environment_archives', []))
        table = self.plan_targets
        combo = self._nov_plan_env
        blocked_table = table.blockSignals(True)
        blocked_combo = combo.blockSignals(True)
        try:
            rows = [['', env.customer_name + ' / ' + env.name, env.address, '', ''] for env in self._plan_profiles]
            fill_table(table, rows)
            table.setMinimumHeight(120)
            table.setMaximumHeight(240)
            combo.clear()
            combo.addItem('选择环境', None)
            for row, env in enumerate(self._plan_profiles):
                item = table.item(row, 0)
                item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
                item.setCheckState(Qt.Checked if env.environment_id in selected else Qt.Unchecked)
                if not env.enabled and env.environment_id not in selected:
                    item.setFlags(item.flags() & ~Qt.ItemIsEnabled)
                table.item(row, 1).setToolTip(env.customer_name + ' / ' + env.name)
                table.item(row, 2).setToolTip(env.address)
                table.setCellWidget(row, 3, QLineEdit(env.username))
                password = QLineEdit()
                password.setEchoMode(QLineEdit.Password)
                table.setCellWidget(row, 4, password)
                display = ' / '.join((part for part in (env.customer_name, env.name or env.address) if part))
                if env.address not in display:
                    display += ' · ' + env.address
                combo.addItem(display, env.environment_id)
                combo.setItemData(combo.count() - 1, display, Qt.ToolTipRole)
            if len(selected) > 1:
                combo.addItem(f'多个环境（{len(selected)}）', tuple(selected))
                combo.setCurrentIndex(combo.count() - 1)
            else:
                key = selected[0] if selected else None
                combo.setCurrentIndex(max(0, combo.findData(key)))
        finally:
            table.blockSignals(blocked_table)
            combo.blockSignals(blocked_combo)
        self._nov_plan_load_primary()

    def _nov_load_plan(self, plan):
        self._nov_plan_loading = True
        try:
            self._edit_plan_id = plan.get("schedule_id")
            self._edit_plan_revision = plan.get("revision")
            self._nov_plan_committed = {
                key: deepcopy(plan.get(key, value)) for key, value in self._nov_plan_defaults().items()
            }
            if "targets" in plan:
                ids = [target["environment_id"] for target in plan["targets"]]
            else:
                ids = list(plan.get("environment_ids", []))
            self._nov_plan_committed["environment_ids"] = ids
            self._nov_plan_settings = deepcopy(plan.get("settings") or {})
            if self._edit_plan_id:
                self._nov_plan_committed["customer_name"] = None
                self.plan_customer_input.setText("按各环境档案的客户")
            else:
                self.plan_customer_input.setText("按各环境档案的客户")
            self.plan_name.setText(self._nov_plan_committed["name"])
            frequency = self.plan_frequency.findData(self._nov_plan_committed["frequency"])
            self.plan_frequency.setCurrentIndex(max(0, frequency))
            self.plan_time.setTime(QTime.fromString(self._nov_plan_committed["local_time"], "HH:mm"))
            self.plan_zone.setCurrentText(self._nov_plan_committed["timezone"])
            self.plan_enabled.setChecked(self._nov_plan_committed["enabled"])
            for index, check in enumerate(self.plan_weekdays):
                check.setChecked(index in self._nov_plan_committed["weekdays"])
            self._nov_populate_plan_targets(ids)
            self.plan_consent.setChecked(False)
            self._nov_authorize_button.setEnabled(bool(self._edit_plan_id))
            self._nov_plan_title.setText(self.plan_name.text() or "新建计划")
            self.plan_editor_status.hide()
        finally:
            self._nov_plan_loading = False

    def _nov_new_plan(self):
        self._nov_plan_creating = True
        self._edit_plan_id = None
        self.__dict__.pop("_nov_plan_pending_selection", None)
        self.plan_list.clearSelection()
        self.plan_list.setCurrentCell(-1, -1)
        self._nov_load_plan(self._nov_plan_defaults())

    def _nov_plan_selected(self,*args):
        if self._nov_plan_loading:return
        self.__dict__.pop("_nov_plan_pending_selection", None)
        sid=self._selected_plan_id()
        if not sid or sid==self._edit_plan_id:return
        plan=next((p for p in getattr(self,'_plans',[]) if p['schedule_id']==sid),None)
        if plan:
            self._nov_plan_creating = False
            self._nov_load_plan(plan)

    def _nov_plan_target_changed(self,item):
        if self._nov_plan_loading or item.column()!=0:return
        self._nov_plan_autosave('environment_ids');self._nov_plan_load_primary()

    def _nov_plan_environment_changed(self,*args):
        if self._nov_plan_loading:return
        selected=self._nov_plan_env.currentData()
        if isinstance(selected,tuple):return
        self._nov_plan_loading=True
        try:
            for r,e in enumerate(self._plan_profiles):self.plan_targets.item(r,0).setCheckState(Qt.Checked if e.environment_id==selected else Qt.Unchecked)
        finally:self._nov_plan_loading=False
        self._nov_plan_autosave('environment_ids');self._nov_plan_load_primary()

    def _nov_plan_primary_row(self):
        selected=self._nov_plan_env.currentData()
        for r,e in enumerate(self._plan_profiles):
            if e.environment_id==selected:return r
        return next((r for r in range(self.plan_targets.rowCount()) if self.plan_targets.item(r,0).checkState()==Qt.Checked),None)

    def _nov_plan_load_primary(self):
        r=self._nov_plan_primary_row()
        for proxy,column in ((self._nov_plan_user,3),(self._nov_plan_password,4)):
            proxy.blockSignals(True);source=self.plan_targets.cellWidget(r,column) if r is not None else None;proxy.setText(source.text() if source else '');proxy.setEnabled(source is not None);proxy.blockSignals(False)

    def _nov_plan_credential_changed(self,column,text):
        if self._nov_plan_loading:return
        r=self._nov_plan_primary_row()
        if r is not None:self.plan_targets.cellWidget(r,column).setText(text)

    def _nov_plan_autosave(self, field):
        if self._nov_plan_loading or getattr(self, "_batch_closing", False):
            return
        from vstacklens.application.batch_inspection import BatchSettings

        if self._nov_plan_committed is None:
            self._nov_plan_committed = self._nov_plan_defaults()
        values = {
            "name": self.plan_name.text().strip(),
            "frequency": self.plan_frequency.currentData(),
            "weekdays": [i for i, check in enumerate(self.plan_weekdays) if check.isChecked()],
            "local_time": self.plan_time.time().toString("HH:mm"),
            "timezone": self.plan_zone.currentText(),
            "enabled": self.plan_enabled.isChecked(),
            "environment_ids": [
                environment.environment_id for row, environment in enumerate(self._plan_profiles)
                if self.plan_targets.item(row, 0).checkState() == Qt.Checked
            ],
            "customer_name": None,
        }
        candidate = deepcopy(self._nov_plan_committed)
        candidate[field] = values[field]
        if candidate == self._nov_plan_committed and self._edit_plan_id:
            return
        missing_days = candidate["frequency"] == "weekly" and not candidate["weekdays"]
        if not candidate["name"] or not candidate["environment_ids"] or missing_days:
            if not self._edit_plan_id:
                self._nov_plan_committed = candidate
            return
        previous_settings = getattr(self, "_nov_plan_settings", {})
        try:
            settings = BatchSettings(
                self._db_path(),
                Path(previous_settings.get("report_output_dir") or self.default_report_dir_input.path_value()),
                Path(previous_settings.get("rulepack_path") or self.rulepack_path_input.path_value()),
                customer_name=candidate["customer_name"],
            )
            saved = self._plan_service().save_plan(
                name=candidate["name"],
                environment_ids=candidate["environment_ids"],
                settings=settings,
                frequency=candidate["frequency"],
                weekdays=candidate["weekdays"],
                local_time=candidate["local_time"],
                timezone_name=candidate["timezone"],
                enabled=candidate["enabled"],
                schedule_id=self._edit_plan_id,
                expected_revision=self._edit_plan_revision,
            )
            self._nov_plan_creating = False
            self._edit_plan_id = saved["schedule_id"]
            self._edit_plan_revision = saved["revision"]
            self._nov_plan_committed = candidate
            self._nov_plan_settings = deepcopy(saved.get("settings") or previous_settings)
            self._clear_plan_passwords()
            self._nov_plan_password.clear()
            self.plan_consent.setChecked(False)
            self._nov_authorize_button.setEnabled(True)
            self._nov_plan_title.setText(candidate["name"])
            self._nov_plan_saved.setText("已自动保存")
            self._nov_plan_feedback_timer.start(3000)
            self.plan_editor_status.hide()
            self._nov_plan_pending_selection = saved["schedule_id"]
            self._reload_plans()
        except (ValueError, OSError, sqlite3.Error) as exc:
            self.plan_editor_status.setText(hide_rule_ids(str(exc)))
            self.plan_editor_status.show()

    def _nov_authorize(self):
        # Only this explicit action sets the original consent control.
        self.plan_consent.setChecked(True);self._authorize_plan();self._nov_plan_password.clear();self.plan_editor_status.show()
        if self.plan_editor_status.text().startswith('已授权'):self.plan_editor_status.setText('已授权')
        else:self.plan_editor_status.setText(self.plan_editor_status.text().replace('请先保存设置','请先完成有效设置').replace('请先保存计划','请先填写计划'))

    def _nov_toggle_selected_plan(self):
        sid = self._selected_plan_id() or self._edit_plan_id
        plan = next((item for item in getattr(self, '_plans', []) if item['schedule_id'] == sid), None)
        if plan is None:
            self.plan_editor_status.setText('请先选择一个已保存的计划。')
            self.plan_editor_status.show()
            return
        try:
            saved = self._plan_service().set_enabled(sid, not plan['enabled'])
            if sid == self._edit_plan_id:
                self._edit_plan_revision = saved['revision']
                self._nov_plan_committed['enabled'] = saved['enabled']
                self._nov_plan_loading = True
                try:
                    self.plan_enabled.setChecked(saved['enabled'])
                finally:
                    self._nov_plan_loading = False
                self._clear_plan_passwords()
                self._nov_plan_password.clear()
                self.plan_consent.setChecked(False)
            self._nov_disable_button.setText('停用' if saved['enabled'] else '启用')
            self._reload_plans()
        except (ValueError, OSError, sqlite3.Error) as exc:
            self.plan_editor_status.setText(hide_rule_ids(str(exc)))
            self.plan_editor_status.show()

    def _nov_plan_snapshot(self, plans, outcomes):
        self._nov_plan_report_dir.setText("报告保存到：" + str(self.service.load_config().report_output_dir))
        if not hasattr(self, '_nov_plan_columns'):
            return
        self._nov_plan_loading = True
        selected = self.__dict__.pop("_nov_plan_pending_selection", None)
        selected = selected or self._selected_plan_id() or self._edit_plan_id
        blocked = self.plan_list.blockSignals(True)
        waiting = 0
        try:
            self.plan_list.setRowCount(0)
            self.plan_list.setHorizontalHeaderLabels(['计划', '频率', '下次运行', '状态'])
            for plan, (_last, readiness) in zip(plans, outcomes):
                readiness = str(readiness or '')
                days = '、'.join(('一二三四五六日'[day] for day in plan['weekdays']))
                frequency = '每日' if plan['frequency'] == 'daily' else '每周' + days
                needs_grant = plan['enabled'] and readiness.startswith('等待凭据')
                waiting += int(needs_grant)
                state = '已停用' if not plan['enabled'] else '等待授权' if needs_grant else ui_text(readiness or '等待执行')
                index = row(self.plan_list,
                    [plan['name'], frequency + ' ' + plan['local_time'], self._plan_local_time(plan), state],
                    plan['schedule_id'])
                self.plan_list.setCellWidget(index, 3, status_badge('warning' if needs_grant else 'unknown', state))
                if plan['schedule_id'] == selected:
                    self.plan_list.setCurrentCell(index, 0)
                    self._nov_disable_button.setText('停用' if plan['enabled'] else '启用')
            self.plan_list.setMinimumHeight(180)
            self.plan_list.setMaximumHeight(16777215)
            self.plan_list.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.plan_list.show()
            self._nov_plan_waiting.setVisible(bool(waiting))
            self._nov_plan_waiting.title.setText(f'{waiting} 个计划等待授权')
            self._nov_plan_waiting.message.setText('软件重启后要重新输入密码，计划才会运行。')
        finally:
            self.plan_list.blockSignals(blocked)
            self._nov_plan_loading = False
        self._nov_delete_button.setEnabled(bool(self._selected_plan_id()))
        if plans and (not self._edit_plan_id) and not getattr(self, "_nov_plan_creating", False):
            self.plan_list.setCurrentCell(0, 0)
            self._nov_plan_selected()

    def _nov_delete_plan(self):
        from PySide6.QtWidgets import QMessageBox
        sid = self._selected_plan_id()
        plan = next((p for p in getattr(self, '_plans', []) if p['schedule_id'] == sid), None)
        if not plan:
            return
        if QMessageBox.question(self, '删除计划',
                f"确定删除计划“{plan['name']}”？\n已生成的巡检记录和报告会保留。",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        delete = getattr(self._plan_service(), 'delete_plan', None)
        if delete is None:
            self.plan_status.setText('当前程序尚未接入计划删除，请更新后重试。')
            self.plan_editor_status.setText(self.plan_status.text())
            self.plan_editor_status.show()
            self._nov_plan_scroll.ensureWidgetVisible(self.plan_editor_status)
            return
        try:
            delete(sid, plan['revision'])
        except ValueError as exc:
            self.plan_status.setText(str(exc))
            self.plan_editor_status.setText(str(exc))
            self.plan_editor_status.show()
            self._nov_plan_scroll.ensureWidgetVisible(self.plan_editor_status)
            return
        self._edit_plan_id = None
        self._nov_new_plan()
        self._reload_plans()

    def _nov_plan_menu(self,point):
        menu=QMenu(self.plan_list);menu.addAction('查看最近结果',self._nov_view_plan_result);menu.addAction('清除本计划授权',self._revoke_plan);menu.exec(self.plan_list.viewport().mapToGlobal(point))

    def _nov_view_plan_result(self):
        from vstacklens.desktop.november_reads import start_read
        sid=self._selected_plan_id();manager=self._plan_service()
        if not sid:return
        def read():
            records=manager.store.occurrences(sid);last=records[0] if records else {}
            if not last.get('batch_id'):return {'reason':last.get('reason') or '该计划尚无巡检结果或报告。'}
            snapshot=manager.batch.store.snapshot(last['batch_id'])
            for item in snapshot['items']:
                item['_formats']=self.service.desktop_report_formats(Path(snapshot['db_path']),item['run_id']) if item.get('run_id') else {}
            return snapshot
        def show(snapshot):
            if sid!=self._selected_plan_id() or getattr(self,'_batch_closing',False):return
            if 'items' not in snapshot:self.plan_status.setText(hide_rule_ids(snapshot['reason']));return
            from vstacklens.desktop.batch_inspection import LABELS,delivery_label
            self._plan_result_items=snapshot['items'];self.plan_results.setRowCount(0)
            for item in snapshot['items']:
                r=row(self.plan_results,[item['target']['name'],LABELS.get(item['state'],'资料不足'),LABELS.get(item['collection_state'],'资料不足'),LABELS.get(item['analysis_state'],'资料不足'),delivery_label(item),hide_rule_ids(item.get('reason','')),''])
                formats=item['_formats'];b=action('查看报告',lambda _=False,fs=formats:self._open_path_safe(next(iter(fs.values())).parent) if fs else None,quiet=True);b.setEnabled(bool(formats));self.plan_results.setCellWidget(r,6,b)
            self._nov_plan_results_fold.show();self._nov_plan_results_fold.body.show()
        start_read(self,read,show,self.plan_status.setText)

    def _batch_open_report(self, run_id, db_path=None):
        from vstacklens.desktop.november_reads import start_read
        db = Path(db_path) if db_path else self._db_path()

        def open_result(formats):
            if not getattr(self, '_batch_closing', False):
                self._open_registered_formats(formats)
        start_read(self, lambda: self.service.desktop_report_formats(db, run_id), open_result,
            self.batch_summary.setText)

    def _open_registered_formats(self, formats):
        path = next((Path(candidate) for candidate in formats.values() if Path(candidate).is_file()), None)
        if path is not None:
            self._open_path_safe(path)

    def _show_latest_standard_report(self):
        viewed = self.__dict__.get("_historical_view")
        if viewed is not None and self._active_module in {"risk_center", "asset_center"}:
            run_id = viewed.run_id
        else:
            run_id = getattr(self, "_home_data", {}).get("run_id")
        self._open_registered_formats(self._desktop_report_formats.get(run_id, {}))

    def _nov_inspection_band(self,band):
        narrow=band in {'narrow','very_narrow','tiny'}
        if hasattr(self, '_v5_deck_layout'):
            single = band in {'very_narrow', 'tiny'}
            self._v5_deck_layout.setDirection(QBoxLayout.TopToBottom if single else QBoxLayout.LeftToRight)
            for card in self._v5_type_cards:
                card.description.setVisible(not single)
                card.line.setVisible(not single)
            self._v5_running_bottom.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
            self._v5_recent.columns.setDirection(QBoxLayout.LeftToRight if band == "wide" else QBoxLayout.TopToBottom)
        if hasattr(self, '_nov_result_row'):
            self._nov_result_row.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
            self._nov_result_row.setStretch(0, 0 if narrow else 1)
            self._v5_result_title.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
        if hasattr(self, '_nov_form_columns'):
            direction = QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight
            if direction != self._nov_form_columns.direction():
                self._nov_form_columns.setDirection(direction)
                self._nov_standard_states.updateGeometry()
        if hasattr(self, '_deep_columns'):
            self._deep_columns.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
            self._bp_panel.config_group.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
        if hasattr(self,'_nov_plan_columns'):self._nov_plan_columns.setDirection(QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight)
