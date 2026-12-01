"""List-first pages using existing services and cached identities."""
from __future__ import annotations
from pathlib import Path
import json
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction,QKeySequence,QFont
from PySide6.QtWidgets import (QWidget,QLabel,QVBoxLayout,QHBoxLayout,QGridLayout,QSplitter,QScrollArea,
    QHeaderView,QTableWidgetItem,QLineEdit,QMenu,QApplication,QSizePolicy,QFrame,QPushButton)
from vstacklens.desktop.home_page import size_host_columns
from vstacklens.desktop.ui_components import Card,TextTabs,action,label,CategoryTag,UsageCell,top_aligned_card
from vstacklens.desktop.widgets import PageHeader,NoWheelComboBox,status_badge,risk_badge,ElidingLabel
from vstacklens.desktop.home_page import clear,row,table_for,table_height,capacity,text,datastore_type_label
from vstacklens.desktop.presentation import ui_text,local_time,metadata_text,power_state
from vstacklens.desktop.theme import SIZES


def page_shell(title,legacy):
    page=QWidget();box=QVBoxLayout(page);box.setContentsMargins(24,18,24,24);box.setSpacing(14)
    header=PageHeader(title);box.addWidget(header);legacy.setParent(page);legacy.hide()
    return page,box,header


def scroll_detail(content):
    scroll=QScrollArea();scroll.setWidgetResizable(True);scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff);scroll.setWidget(content);scroll.setMinimumWidth(0);return scroll


def kv(rows):
    body=QWidget();body.setObjectName('plainSurface');grid=QGridLayout(body);grid.setContentsMargins(0,0,0,0);grid.setHorizontalSpacing(14);grid.setVerticalSpacing(5)
    for i,(key,value) in enumerate(rows):
        grid.addWidget(label(key,'muted'),i,0,Qt.AlignTop);v=label(metadata_text(value));v.setWordWrap(True);v.setTextInteractionFlags(Qt.TextSelectableByMouse);v.setToolTip(v.text());grid.addWidget(v,i,1)
    grid.setColumnStretch(1,1);return body


def archive_conclusion(value):
    """Short state in the archive; original diagnostics remain in task records."""
    text = ui_text(value)
    if text.startswith('连接失败'):
        return '连接失败'
    return text


def host_allocation(props):
    from vstacklens.application.home_view import number

    ratio = number(props.get("host_vcpu_to_pcpu_ratio"))
    if ratio is None:
        return None
    vcpus = number(props.get("host_vcpu_allocated"))
    cores = number(props.get("host_pcpu_count"))
    value = f"{ratio:.1f}:1"
    return f"{vcpus:g} vCPU / {cores:g} 核，{value}" if vcpus is not None and cores else value


class HistoryScopeBanner(QFrame):
    def __init__(self, restore):
        super().__init__()
        self.setObjectName("sectionCard")
        self.caption = label("", bold=True)
        self.restore = action("返回最新", restore, quiet=True)
        line = QHBoxLayout(self)
        line.setContentsMargins(12, 4, 12, 4)
        line.addWidget(self.caption, 1)
        line.addWidget(self.restore)
        self.hide()

    def display(self, run_id, timestamp):
        stamp = local_time(timestamp, compact=True)
        self.caption.setText("正在查看 " + stamp + " 巡检" if run_id else "")
        self.setVisible(bool(run_id))


class NovemberListMixin:
    def _browse_field(self, key, default=None):
        view = self.__dict__.get("_historical_view")
        if isinstance(view, dict):
            return view.get(key, default)
        return getattr(view, key, default)

    def _list_result_model(self):
        if self.__dict__.get("_historical_view") is not None:
            return self._browse_field("model", {}) or {}
        if self.__dict__.get("_product_scope_target_id"):
            return {}
        return getattr(self, "_home_data", {})

    def _explicit_product_result(self):
        selected = self.__dict__.get("_product_scope_target_id")
        if not selected or self._browse_field("run_id"):
            return None
        runs = self._group_product_data()["runs"]
        requested = self.__dict__.get("_explicit_product_history")
        if requested and requested[0] == selected and requested[1]:
            return runs.get(requested[1])
        preferred = self.__dict__.get("_asset_product_runs", {}).get(self._product_view_key(selected))
        return runs.get(preferred) or next(iter(runs.values()), None)

    def _risk_report_files(self):
        from pathlib import Path

        self._risk_report_unavailable = ""
        run_id = self._browse_field("run_id") or self._list_result_model().get("run_id")
        formats = getattr(self, "_desktop_report_formats", {}).get(run_id, {})
        runs = self._group_product_data().get("runs", {})
        linked = [run for run in runs.values() if any(
            row.get("product") == "vcenter" and row.get("legacy_run_id") == run_id
            for row in run.get("target_runs", [])
        )]
        if linked:
            if len(linked) != 1:
                self._risk_report_unavailable = "本次综合巡检的报告关联不唯一，请到报告中心核对。"
                return []
            run = linked[0]
            formats = self._available_product_reports(run["run_id"], run)
            if not formats:
                self._risk_report_unavailable = "本次综合报告未登记成功，或报告文件已不在原位置。"
        elif not self._browse_field("run_id") and self.__dict__.get("_product_scope_target_id"):
            run = self._explicit_product_result()
            formats = self._available_product_reports(run["run_id"], run) if run else {}
        candidates = [Path(formats[kind]) for kind in ("PDF", "Word", "HTML") if formats.get(kind)]
        return [path for path in candidates if path.is_file()]

    def _open_browsed_risk_report(self):
        files = self._risk_report_files()
        if files:
            self._open_path_safe(files[0])
        else:
            self._sync_history_banners()

    def _sync_history_banners(self):
        run_id = self._browse_field("run_id")
        stamp = self._browse_field("timestamp")
        for name in ("_risk_history_banner", "_asset_history_banner"):
            banner = self.__dict__.get(name)
            if banner is not None:
                banner.display(run_id, stamp)
        available = not self.__dict__.get("_browse_pending", False) and bool(self._risk_report_files())
        for name in ("_nov_browsed_report", "_nov_detail_report"):
            control = self.__dict__.get(name)
            if control is not None:
                control.setEnabled(available)
                control.setToolTip(self.__dict__.get("_risk_report_unavailable", ""))
        key = (
            self._db_path().resolve(), self.__dict__.get("_environment_group_key"),
            self._environment_id, run_id, self._list_result_model().get("run_id"),
        )
        if key == self.__dict__.get("_list_display_key"):
            return
        self._remember_product_position()
        self._explicit_product_history = None
        self._list_display_key = key
        self._nov_product_run_id = None
        self._nov_asset_selected = None
        self._nov_asset_limit = 50
        self._selected_risk_objects = []
        if hasattr(self, "_nov_risk_page"):
            self.risk_list.setCurrentItem(None)
            self.risk_examples.setRowCount(0)
            self.risk_detail.clear()
            self._nov_risk_scroll.hide()
        if hasattr(self, "_nov_asset_page"):
            self.asset_table.setCurrentItem(None)
            self._nov_asset_scroll.hide()
            clear(self._nov_asset_card.box)

    def _list_product_data(self):
        from types import SimpleNamespace
        from vstacklens.application.report_names import archive_address

        current = self._group_product_data()
        run_id = self._browse_field("run_id")
        if not run_id:
            return current
        tag = self.__dict__.get("_historical_product_cache")
        if tag and tag[0] is current and tag[1] == run_id:
            return tag[2]
        targets = {}
        runs = {}
        for job_id, job in current["runs"].items():
            rows = [entry for entry in job.get("target_runs", []) if entry.get("product") == "vcenter"]
            owners = {entry["target_id"] for entry in rows if entry.get("legacy_run_id") == run_id}
            if not owners:
                continue
            frozen = {}
            for item in job.get("targets", []):
                if item.get("product") not in {"nsx", "avi"}:
                    continue
                parent = item.get("owner_vcenter_id")
                if (parent and parent not in owners) or (not parent and len(rows) != 1):
                    continue
                frozen[item["target_id"]] = item
            modules = [
                module for module in job.get("modules", [])
                if module.get("target_id") in frozen and module.get("product") == frozen[module["target_id"]]["product"]
            ]
            if not frozen:
                continue
            for identifier, target in frozen.items():
                targets.setdefault(identifier, SimpleNamespace(
                    target_id=identifier, product=target["product"], name=target.get("name", ""),
                    address=archive_address(target.get("host"), target.get("port")),
                    customer_name=target.get("customer_name", ""),
                ))
            runs[job_id] = {**job, "targets": list(frozen.values()), "modules": modules}
        projected = {"targets": list(targets.values()), "runs": runs}
        self._historical_product_cache = (current, run_id, projected)
        return projected

    def _list_product_modules(self, model):
        if not self._browse_field("run_id"):
            selected = self.__dict__.get("_product_scope_target_id")
            if selected:
                run = self._explicit_product_result()
                return [m for m in (run or {}).get("modules", []) if m.get("target_id") == selected]
            return model.get("product_modules", [])
        return [module for run in self._list_product_data()["runs"].values() for module in run["modules"]]

    def _resize_batch_pages(self):
        assets = self.__dict__.get("asset_table")
        if assets is not None and self.__dict__.get("_nov_asset_kind") != "HostSystem":
            assets.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)

    def _new_risk_page(self, legacy):
        page, box, head = page_shell("风险中心", legacy)
        self._nov_risk_page = page
        self._nov_risk_head = head
        self._nov_browsed_report = action("打开报告", self._open_browsed_risk_report, quiet=True)
        self._nov_browsed_report.setEnabled(False)
        head.add_action(self._nov_browsed_report)
        self._v5_risk_filters = {}
        for choice, role in (("全部等级", "neutral"), ("P1", "P1"), ("P2", "P2"), ("P3", "P3")):
            control = action(choice if role != "neutral" else "全部",
                             lambda _=False, key=choice: self.risk_level_filter.setCurrentText(key))
            control.setObjectName("riskLevelFilter")
            control.setFixedHeight(22)
            control.setProperty("pill", role)
            control.setCheckable(True)
            head.add_action(control)
            self._v5_risk_filters[choice] = control
        self._risk_history_banner = HistoryScopeBanner(lambda: self._return_to_latest())
        box.addWidget(self._risk_history_banner)
        filters = QHBoxLayout()
        self.risk_change_filter = NoWheelComboBox()
        self.risk_change_filter.addItems(["全部变化", "新增", "变差", "改善", "未变化"])
        self.risk_change_filter.currentTextChanged.connect(self._populate_risk_table)
        self.risk_level_filter.hide()
        filters.addWidget(self.risk_change_filter)
        filters.addWidget(self.risk_non_reported)
        listing = Card()
        listing.box.addWidget(self.risk_keyword_input)
        listing.box.addLayout(filters)
        self.risk_list.setColumnCount(4)
        self.risk_list.setHorizontalHeaderLabels(["等级", "问题", "涉及", "比上次"])
        self.risk_list.setMinimumWidth(0)
        self.risk_list.horizontalHeader().hide()
        self.risk_list.setMinimumHeight(116)
        self.risk_list.setMaximumHeight(16777215)
        self.risk_list.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._nov_detail_report = next(
            button for button in self.risk_detail_card.findChildren(QPushButton) if button.text() == "查看关联报告"
        )
        self._nov_detail_report.clicked.disconnect(self._show_latest_standard_report)
        self._nov_detail_report.clicked.connect(self._open_browsed_risk_report)
        self._nov_detail_report.setEnabled(False)
        self._nov_detail_report.setText("在报告中查看")
        locate = action("在资产中心定位", self._v5_locate_risk, primary=True)
        self.risk_detail_card.layout.itemAt(self.risk_detail_card.layout.count()-1).layout().addWidget(locate)
        self.risk_detail_card.setMinimumWidth(0)
        self._v5_impact = label("")
        self._v5_impact.setWordWrap(True)
        self._v5_impact.setObjectName("riskImpact")
        self.risk_detail_card.layout.insertWidget(2, self._v5_impact)
        self._v5_impact.hide()
        self._nov_historical_objects = QWidget()
        self._nov_historical_objects.setObjectName('plainSurface')
        historical_box = QVBoxLayout(self._nov_historical_objects)
        historical_box.setContentsMargins(0, 0, 0, 0)
        historical_box.setSpacing(8)
        self.risk_detail_card.layout.insertWidget(self.risk_detail_card.layout.indexOf(self.risk_examples), self._nov_historical_objects)
        self._nov_historical_objects.hide()
        self._nov_related_objects_title = next((control for control in self.risk_detail_card.findChildren(QLabel)
                                                if control.text() == '相关对象'), None)
        # Transfer ownership before attaching the existing body to the new scroll area.
        self.risk_details_scroll.takeWidget()
        self._nov_risk_scroll = scroll_detail(self.risk_detail_card)
        self.risk_splitter.setParent(page)
        listing.box.addWidget(self.risk_list, 1)
        self.risk_splitter.insertWidget(0, listing)
        self.risk_detail_side.setParent(legacy)
        self.risk_detail_side.hide()
        self.risk_splitter.addWidget(self._nov_risk_scroll)
        self.risk_splitter.setSizes([800, 500])
        box.addWidget(self.risk_splitter, 1)
        self.risk_empty.setParent(page)
        self.risk_empty.setText("没有匹配的问题")
        box.addWidget(self.risk_empty)
        self.risk_empty.setAlignment(Qt.AlignTop)
        self.risk_empty.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        for name in ("risk_engineer_fold", "risk_detail_open_button"):
            item = getattr(self, name, None)
            if item:
                item.hide()
        self._nov_risk_extra = {}
        self.risk_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.risk_list.customContextMenuRequested.connect(self._risk_context_menu)
        return page

    def _v5_locate_risk(self):
        objects = getattr(self, "_selected_risk_objects", ())
        if objects:
            item = objects[0]
            self._modern_asset_route(item.object_type, item.object_name, getattr(item, "object_key", None))
        else:
            self.go_to_module("asset_center")

    def _risk_context_menu(self, point):
        item = self.risk_list.currentItem()
        detail = self.risk_detail.toPlainText() if item and isinstance(item.data(Qt.UserRole), int) else ""
        menu = QMenu(self.risk_list)
        copy = menu.addAction("复制详细记录", lambda: QApplication.clipboard().setText(detail))
        copy.setEnabled(bool(detail))
        menu.exec(self.risk_list.viewport().mapToGlobal(point))

    def _modern_risk_populate(self):
        if not hasattr(self, '_nov_risk_page'):
            return
        model = self._list_result_model()
        from vstacklens.products.risk_summary import with_product_summary
        model = with_product_summary(model, self._list_product_modules(model))
        cal = model.get('caliber', {})
        old = self.risk_list.currentItem()
        old_key = old.data(Qt.UserRole + 2) if old else None
        scroll = self.risk_list.verticalScrollBar().value()
        keyword = self.risk_keyword_input.text().casefold().strip()
        level = self.risk_level_filter.currentText()
        counts = (cal.get("counts") or {})
        for choice, control in self._v5_risk_filters.items():
            value = cal.get("problem_count") if choice == "全部等级" else counts.get(choice)
            control.setText(("全部" if choice == "全部等级" else choice) + (f" {value}" if value is not None else ""))
            control.setChecked(level == choice)
            role = choice if choice in ("P1", "P2", "P3") and (value or control.isChecked()) else "neutral"
            if control.property("pill") != role:
                control.setProperty("pill", role)
                control.style().unpolish(control)
                control.style().polish(control)
        change = self.risk_change_filter.currentText()
        compare = {r['key']: r for r in model.get('problem_rows', [])}
        self._risk_groups = []
        self._nov_risk_extra = {}
        self.risk_list.blockSignals(True)
        self.risk_list.setSortingEnabled(False)
        self.risk_list.setRowCount(0)
        self.risk_list.clearSpans()

        def append(category, items, reason='', extra=None):
            i = len(self._risk_groups)
            self._risk_groups.append((category, items, reason))
            key = (category.get('category_id') or category.get('title'), reason)
            delta = compare.get(category.get('category_id'), {})
            r = row(self.risk_list,
                ['—' if reason else category['priority'], category['title'],
                    text(category.get('affected_object_count'), ' 个'), delta.get('change_text', '')], i)
            for c in range(4):
                self.risk_list.item(r, c).setData(Qt.UserRole + 2, key)
            self.risk_list.item(r, 2).setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            from vstacklens.desktop.inspection_v5 import pill
            font = self.risk_list.item(r, 1).font()
            font.setBold(True)
            self.risk_list.item(r, 1).setFont(font)
            affected = category.get("affected_object_count")
            if affected is not None:
                self.risk_list.setCellWidget(r, 2, pill(f"{affected} 个对象"))
            if delta.get("change_text"):
                self.risk_list.setCellWidget(r, 3, pill(delta["change_text"]))
            self.risk_list.setRowHeight(r, 44)
            if extra:
                self._nov_risk_extra[i] = extra
            if not reason and category.get('priority') in {'P1', 'P2', 'P3'}:
                self.risk_list.setCellWidget(r, 0, risk_badge(category['priority']))
            elif extra and extra.get('product'):
                self.risk_list.setCellWidget(r, 0, CategoryTag(extra['product'].upper()))
                self.risk_list.item(r, 2).setText('')
            if old_key == key:
                self.risk_list.setCurrentCell(r, 1)
        for category in cal.get('categories', []):
            items = [
                i for i in self._all_risk_items if i.category_id == category['category_id']
                and (not i.non_report_reason)]
            if level != '全部等级' and category['priority'] != level:
                continue
            if keyword and keyword not in (
                category['title'] + ' ' + ' '.join((i.object_name for i in items))).casefold():
                continue
            delta = compare.get(category['category_id'], {}).get('change', 'unchanged')
            if change != '全部变化' and delta != {'新增': 'new', '变差': 'worse', '改善': 'better', '未变化': 'unchanged'}[change]:
                continue
            append(category, items)
        resolved = [r for r in model.get('problem_rows', []) if r.get('resolved')]
        if resolved and change == '全部变化':
            row(self.risk_list, ['比上次已解决'], group=True)
            for r in resolved:
                if keyword and keyword not in r['title'].casefold():
                    continue
                append(r['category'], [], '已解决', r)
                for c in range(4):
                    self.risk_list.item(self.risk_list.rowCount() - 1, c).setData(Qt.UserRole + 1, 'resolved')
        if self.risk_non_reported.isChecked():
            hidden = [
                i for i in self._all_risk_items if i.non_report_reason
                and (not keyword or keyword in (i.title + i.object_name).casefold())]
            if hidden:
                row(self.risk_list, ['不进入客户报告'], group=True)
            for item in hidden:
                append({'title': item.title, 'priority': item.risk_level, 'affected_object_count': 1}, [item],
                    item.non_report_reason)
        product_rows = []
        for module in self._list_product_modules(model):
            from vstacklens.desktop.product_evidence import risk_product_checks
            for check in risk_product_checks(module):
                if check.get('status') == 'normal':
                    continue
                if level in {'P1', 'P2', 'P3'} and check.get('risk_level') != level:
                    continue
                title = check.get('title') or '检查记录'
                if keyword and keyword not in (
                    title + str(check.get('object_name') or module.get('target_name'))).casefold():
                    continue
                product_rows.append((module, check))
        if product_rows:
            row(self.risk_list, ['NSX、AVI 检查'], group=True)
        for module, check in product_rows:
            priority = check.get('risk_level') or ''
            append({'title': check.get('title') or '检查记录', 'priority': priority,
                    'affected_object_count': 1 if priority else None}, [],
                '' if priority else '资料不足' if check.get('risk_assessment') else '历史未分级',
                {'product': module['product'], 'module': module, 'check': check})
        self.risk_list.setColumnWidth(0, 70)
        self.risk_list.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self.risk_list.setMaximumHeight(16777215)
        self.risk_list.setColumnWidth(2, 90)
        self.risk_list.setColumnWidth(3, 170)
        self.risk_list.setColumnHidden(3, not bool(model.get('comparison')))
        self.risk_list.blockSignals(False)
        self.risk_splitter.setVisible(bool(self._risk_groups))
        self.risk_empty.setVisible(not self._risk_groups)
        self.risk_empty.setText('没有匹配的问题' if model.get('has_data') else '尚无标准巡检记录')
        if self.__dict__.get("_product_scope_target_id") and not self._browse_field("run_id"):
            run = self._explicit_product_result() or {}
            target = next((
                item for item in run.get("targets", []) if item.get("target_id") == self._product_scope_target_id
            ), {})
            self._nov_risk_head.set_subtitle(target.get("name", ""))
        else:
            stamp = model.get("timestamp")
            when = f"{local_time(stamp, compact=True)} 巡检" if stamp else ""
            totals = []
            for key, unit in (("problem_count", "类问题"), ("affected_total", "个涉及对象")):
                if cal.get(key) is not None:
                    totals.append(f"{cal[key]} {unit}")
            self._nov_risk_head.set_subtitle(" · ".join(part for part in (when, "，".join(totals)) if part))
        if self._risk_groups:
            if self.risk_list.currentRow() < 0:
                first = next((i for i in range(self.risk_list.rowCount()) if self.risk_list.item(i, 1) is not None))
                self.risk_list.setCurrentCell(first, 1)
            self._modern_risk_selected()
            self.risk_list.verticalScrollBar().setValue(scroll)

    def _modern_risk_selected(self, *args):
        clear(self._nov_historical_objects.layout())
        self._nov_historical_objects.hide()
        self.risk_examples.show()
        if self._nov_related_objects_title is not None:
            self._nov_related_objects_title.setText('相关对象')
        entry = self.risk_list.currentItem()
        index = entry.data(Qt.UserRole) if entry else None
        if not isinstance(index, int) or not 0 <= index < len(self._risk_groups):
            self._selected_risk_objects = []
            self.risk_detail.clear()
            self._nov_risk_scroll.hide()
            return
        extra = self._nov_risk_extra.get(index)
        if extra:
            category, _, _ = self._risk_groups[index]
            self.risk_title.setText(category["title"])
            self.risk_title.setToolTip(category["title"])
            self._selected_risk_objects = []
            self.risk_examples.setRowCount(0)
            self.risk_evidence_hint.hide()
            self._clear_layout(self.risk_badge_row)
            if extra.get("product"):
                from vstacklens.desktop.product_presentation import check_presentation
                check = extra["check"]
                presentation = check_presentation(check)
                self.risk_current.setText(presentation["fact"] or presentation["label"])
                self.risk_advice.setText(ui_text(check.get("recommendation") or "资料不足"))
                self.risk_object_count.setText(extra["module"].get("target_name", ""))
                from vstacklens.desktop.inspection_v5 import LEVEL_NAMES, pill
                level = category.get("priority")
                if level in LEVEL_NAMES:
                    self.risk_badge_row.addWidget(pill(f"{level} {LEVEL_NAMES[level]}", level))
                self.risk_badge_row.addWidget(CategoryTag(extra["product"].upper()))
            else:
                self.risk_current.setText(extra.get("change_text", "已解决"))
                self.risk_advice.setText("本次未再发现")
                self.risk_object_count.setText("涉及 0 个对象")
            self.risk_detail.setPlainText("\n".join((
                self.risk_title.text(), self.risk_current.text(), self.risk_advice.text(),
            )))
        else:
            from vstacklens.desktop.layout3a import Layout3aMixin
            Layout3aMixin._risk_selection_changed(self)
        category, _, _ = self._risk_groups[index]
        impact = category.get("potential_impact") or ""
        from vstacklens.reports.customer_names import hide_rule_ids
        self._v5_impact.setText(hide_rule_ids(ui_text(impact)))
        self._v5_impact.setVisible(bool(impact))
        self.risk_detail_card.show()
        self._nov_risk_scroll.show()
        self.risk_detail_dialog.hide()
        self._risk_relayout_details()

    def _show_historical_advice(self, category, items):
        from vstacklens.desktop.risk_display import historical_advice_groups
        from vstacklens.desktop.layout3a import FoldSection
        groups = historical_advice_groups(items, category)
        if self._nov_related_objects_title is not None:
            self._nov_related_objects_title.setText('对象明细')
        self.risk_current.setText('影响对象：' + text(category.get('affected_object_count'), ' 个'))
        advice = []
        for group in groups:
            expected = list(dict.fromkeys(ui_text(item.expected_state) for item in group['items'] if item.expected_state))
            baseline = '\n当次建议值：' + '；'.join(expected) if expected else ''
            advice.append(f"{group['caption']}：\n{ui_text(group['advice'])}" + baseline)
        self.risk_advice.setText('\n\n'.join(advice))
        for group in groups:
            details = table_for(self, ['对象', '当次保存值'])
            for item in group['items']:
                index = row(details, [item.object_name, ui_text(item.current_observed) or '资料不足'])
                for column in range(details.columnCount()):
                    details.item(index, column).setToolTip(details.item(index, column).text())
            table_height(details)
            fold = FoldSection(group['caption'] + ' · 展开对象', details)
            self._nov_historical_objects.layout().addWidget(fold)
        self.risk_examples.hide()
        self._nov_historical_objects.show()

    def _risk_relayout_details(self):
        if not hasattr(self,'_nov_risk_scroll'):
            from vstacklens.desktop.layout3a import Layout3aMixin
            return Layout3aMixin._risk_relayout_details(self)
        stacked = getattr(self, "_ui_band", "wide") != "wide"
        self.risk_splitter.setOrientation(Qt.Vertical if stacked else Qt.Horizontal)
        self.risk_splitter.setSizes([260, 360] if stacked else [770, 550])

    def _open_risk_details(self,*args):
        if hasattr(self,'_nov_risk_scroll'):self._modern_risk_selected();return
        from vstacklens.desktop.layout3a import Layout3aMixin
        return Layout3aMixin._open_risk_details(self,*args)

    def _close_risk_details(self):
        if hasattr(self,'_nov_risk_scroll'):self._nov_risk_scroll.hide();return
        from vstacklens.desktop.layout3a import Layout3aMixin
        return Layout3aMixin._close_risk_details(self)

    def _new_report_page(self,legacy):
        page, box, head = page_shell('报告中心', legacy)
        self._nov_report_page = page
        head.add_action(action("打开输出目录", lambda: self._open_path_safe(Path(self.default_report_dir_input.path_value()))))
        filters = QHBoxLayout()
        filters.addWidget(self.report_filters['type'])
        filters.addWidget(self.report_filters['time'])
        filters.addWidget(self.report_search_input, 1)
        self.report_search_input.setPlaceholderText('报告名称')
        box.addLayout(filters)
        self._nov_report_card = Card()
        self._nov_report_title = ElidingLabel('', plain_text=True)
        self._nov_report_title.setProperty('uiRole', 'detail')
        title_font = QFont(self._nov_report_title.font())
        title_font.setPixelSize(17)
        title_font.setBold(True)
        self._nov_report_title.setFont(title_font)
        self._nov_report_card.box.addWidget(self._nov_report_title)
        self._nov_report_kv = QVBoxLayout()
        self._nov_report_card.box.addLayout(self._nov_report_kv)
        self._nov_report_actions=QHBoxLayout()
        for title, button in [('打开 PDF', self.report_pdf_button), ('打开 Word', self.report_word_button),
            ('打开 HTML', self.open_selected_report_button)]:
            button.setText(title)
            self._nov_report_actions.addWidget(button)
        self._nov_regenerate_report_button = action('重新生成', self._regenerate_selected_report)
        self._nov_regenerate_report_button.hide()
        self._nov_report_actions.addWidget(self._nov_regenerate_report_button)
        self._nov_report_actions.addStretch()
        self._nov_report_card.box.addLayout(self._nov_report_actions)
        self._nov_report_regeneration_notice = label('')
        self._nov_report_regeneration_notice.setTextFormat(Qt.PlainText)
        self._nov_report_regeneration_notice.setWordWrap(True)
        self._nov_report_regeneration_notice.hide()
        self._nov_report_card.box.addWidget(self._nov_report_regeneration_notice)
        links=QHBoxLayout()
        for title, button in [('打开目录', self.open_selected_dir_button), ('复制路径', self.report_copy_path_button),
            ('从列表移除', self.delete_report_button)]:
            button.setText(title)
            button.setObjectName('quietButton')
            links.addWidget(button)
        links.addStretch()
        self._nov_report_card.box.addLayout(links)
        self._nov_report_card.box.addStretch()
        old_detail = self.report_splitter.widget(1)
        old_detail.setParent(legacy)
        old_detail.hide()
        self._nov_report_scroll = scroll_detail(top_aligned_card(self._nov_report_card))
        self._v5_show_report_details = False
        listing = Card()
        listing.box.setContentsMargins(8, 8, 8, 8)
        listing.box.addWidget(self.report_list, 1)
        self.report_splitter.insertWidget(0, listing)
        self.report_splitter.addWidget(self._nov_report_scroll)
        self.report_splitter.setSizes([700, 600])
        self.report_list.setMinimumHeight(160)
        box.addWidget(self.report_splitter, 1)
        box.addWidget(self.report_center_empty, alignment=Qt.AlignTop)
        # The old detail container remains hidden; its diagnostics can still be copied.
        if self.report_splitter.count() > 2:
            self.report_splitter.widget(1).hide()
        self.report_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.report_list.customContextMenuRequested.connect(self._report_context_menu)
        return page

    def _report_context_menu(self,point):
        menu = QMenu(self.report_list)
        menu.addAction('报告详情', self._v5_toggle_report_details)
        menu.addAction('查看任务', self._report_view_task)
        menu.addAction('打开所在目录', self.open_selected_dir_button.click)
        menu.addAction('复制路径', self.report_copy_path_button.click)
        menu.addAction('复制详细记录', lambda: QApplication.clipboard().setText(self.report_detail.toPlainText()))
        menu.addAction('从列表移除', self.delete_report_button.click)
        menu.exec(self.report_list.viewport().mapToGlobal(point))

    def _v5_toggle_report_details(self):
        self._v5_show_report_details = not self._v5_show_report_details
        self._modern_report_selected()

    def _v5_report_action(self, row_index):
        self.report_list.setCurrentCell(row_index, 0)
        self._regenerate_selected_report()

    def _modern_report_populate(self,*args):
        from vstacklens.desktop.layout3a2 import Layout3a2Mixin
        selected = self._selected_report_item()
        path_key = str(selected.report_dir) if selected else None
        task_key = self._regeneration_run_id(selected)
        path_row = task_row = None
        position=self.report_list.verticalScrollBar().value()
        Layout3a2Mixin._populate_report_list(self,*args)
        from vstacklens.desktop.inspection_v5 import inline_cell, pill
        self.report_list.setHorizontalHeaderLabels(['生成时间','类型','报告','格式','操作'])
        self.report_list.setColumnHidden(4, False)
        self.report_list.setProperty("measureCellWidgets", True)
        action_width = self.report_list.fontMetrics().horizontalAdvance("重新生成") + 2 * SIZES["cell_padding"]
        for r in range(self.report_list.rowCount()):
            index=self.report_list.item(r,0).data(Qt.UserRole);item=self._report_items[index]
            self.report_list.setRowHeight(r, 48)
            self.report_list.item(r, 0).setText(local_time(item.assessment_time))
            kind = self._display_report_kind(item)
            self.report_list.item(r, 1).setText(kind)
            self.report_list.setCellWidget(r, 1, inline_cell(pill(kind, "neutral" if kind == "标准巡检" else "P3")))
            self.report_list.item(r, 2).setText(item.title)
            self.report_list.item(r, 2).setToolTip(f"{item.title} · {self._report_task_label(item)}")
            font = self.report_list.item(r, 2).font()
            font.setBold(True)
            self.report_list.item(r, 2).setFont(font)
            formats = self._report_formats(item)
            missing = self._report_has_missing_file(item)
            # ReportCenterItem carries the task's connection failure as its display status.
            connection_failed = bool(formats) and (
                getattr(item, "connection_failed", False) or item.status == "连接失败"
            )
            format_text = " · ".join(formats) if formats else "文件已移动" if missing else "—"
            if connection_failed:
                format_text = "连接失败 · " + format_text
            self.report_list.item(r, 3).setText(format_text)
            chips = QWidget()
            chips.setObjectName("plainSurface")
            line = QHBoxLayout(chips)
            line.setContentsMargins(0, 0, 0, 0)
            line.setSpacing(5)
            if connection_failed:
                line.addWidget(pill("连接失败", "P1"), alignment=Qt.AlignVCenter)
            for name in formats:
                line.addWidget(pill(name, "success"), alignment=Qt.AlignVCenter)
            if missing and not formats:
                line.addWidget(pill("文件已移动"), alignment=Qt.AlignVCenter)
            line.addStretch()
            self.report_list.setCellWidget(r, 3, chips)
            self.report_list.item(r, 4).setText("")
            if formats:
                opener = action("打开")
                menu = QMenu(opener)
                for name, path in formats.items():
                    menu.addAction("打开 " + name, lambda _=False, p=path: self._open_path_safe(p))
                if missing and self._regeneration_run_id(item):
                    menu.addAction("重新生成", lambda _=False, index=r: self._v5_report_action(index))
                opener.setProperty("reportAction", True)
                opener.setProperty("reportMenu", True)
                opener.setFixedWidth(action_width)
                opener.setMenu(menu)
                self.report_list.setCellWidget(r, 4, inline_cell(opener, align=Qt.AlignRight))
            elif missing and self._regeneration_run_id(item):
                regenerate = action("重新生成", lambda _=False, index=r: self._v5_report_action(index))
                regenerate.setProperty("reportAction", True)
                regenerate.setFixedWidth(action_width)
                self.report_list.setCellWidget(r, 4, inline_cell(regenerate, align=Qt.AlignRight))
            if path_row is None and str(item.report_dir) == path_key:
                path_row = r
            if task_row is None and task_key and self._regeneration_run_id(item) == task_key:
                task_row = r
        selection = path_row if path_row is not None else task_row
        if selection is not None:
            self.report_list.setCurrentCell(selection, 0)
        header = self.report_list.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        self._modern_report_selected()
        self.report_list.verticalScrollBar().setValue(position)

    def _report_formats(self, item):
        from vstacklens.desktop.layout3a2 import Layout3a2Mixin

        if item is None:
            return {}
        metadata = self._report_metadata.get(str(item.payload_path), {}) if item.payload_path else {}
        if "desktop_formats" in metadata:
            registered = metadata["desktop_formats"]
        else:
            registered = Layout3a2Mixin._report_formats(self, item)
        from vstacklens.desktop.report_regeneration import report_regeneration

        returned = report_regeneration(self).formats(self._regeneration_run_id(item))
        return {
            kind: Path(path) for kind, path in {**registered, **returned}.items()
            if kind in {"PDF", "Word", "HTML"} and path and Path(path).is_file()
        }

    def _modern_report_scope(self, item):
        from vstacklens.application.report_names import archive_address, environment_display_name

        if self._is_product_report_item(item):
            targets = self._integrated_report_runs[item.run_id].get("targets", [])
            centers = [target for target in targets if target.get("product") == "vcenter"]
            names = [
                environment_display_name(target.get("name"), archive_address(target.get("host"), target.get("port")))
                for target in centers or targets
            ]
            if centers:
                names.extend(dict.fromkeys(
                    target["product"].upper() for target in targets if target.get("product") in {"nsx", "avi"}
                ))
            return " + ".join(filter(None, names)) or "—"
        identity = getattr(item, "report_identity", None) or {}
        display = identity.get("environment_display_name") or getattr(item, "environment_display_name", "")
        if display:
            return display
        metadata = self._report_metadata.get(str(item.payload_path), {}) if item.payload_path else {}
        record = metadata.get("desktop_record") or {}
        target = metadata.get("vcenter") or metadata.get("vcenter_host") or self._report_targets.get(item.run_id)
        return record.get("environment_name") or target or metadata_text(item.site_name)

    def _modern_report_selected(self, *args):
        if not hasattr(self, "_nov_report_card"):
            return
        self._engineer_report_selection_changed()
        item = self._selected_report_item()
        self._nov_report_card.setVisible(item is not None)
        self._sync_report_regeneration()
        if item is None:
            return
        self._nov_report_title.setText(item.title or self._display_report_kind(item))
        clear(self._nov_report_kv)
        self._nov_report_kv.addWidget(kv([
            ("类型", self._display_report_kind(item)),
            ("范围", self._modern_report_scope(item)),
            ("时间", local_time(item.assessment_time)),
            ("结果", self._nov_report_result_text(item)),
        ]))
        formats = self._report_formats(item)
        primary = next((name for name in ("PDF", "Word", "HTML") if name in formats), None)
        for name, button in (
            ("PDF", self.report_pdf_button), ("Word", self.report_word_button),
            ("HTML", self.open_selected_report_button),
        ):
            button.setText("打开 " + name)
            button.setVisible(name in formats)
            button.setEnabled(name in formats)
            button.setObjectName("primaryButton" if name == primary else "outlineButton")
            button.style().unpolish(button)
            button.style().polish(button)
        for button in (self.open_selected_dir_button, self.report_copy_path_button, self.delete_report_button):
            button.show()
        self._nov_report_scroll.setVisible(self._v5_show_report_details)

    @staticmethod
    def _regeneration_run_id(item):
        return (item.run_id or getattr(item, "specialist_run_id", None)) if item is not None else None

    def _report_has_missing_file(self, item):
        if item is None:
            return False
        registered = dict(getattr(item, "available_formats", None) or {})
        if item.report_path:
            registered['primary'] = item.report_path
        return ("文件缺失" in (item.status or "") or any(
            path and not Path(path).is_file() for path in registered.values()
        ))

    def _sync_report_regeneration(self):
        from vstacklens.desktop.report_regeneration import MISSING_REPORT, report_regeneration

        if not hasattr(self, '_nov_regenerate_report_button'):
            return
        item = self._selected_report_item()
        run_id = self._regeneration_run_id(item)
        regeneration = report_regeneration(self)
        missing = self._report_has_missing_file(item) and not regeneration.formats(run_id)
        button = self._nov_regenerate_report_button
        button.setVisible(bool(missing and run_id))
        button.setEnabled(bool(missing and run_id and regeneration.active is None))
        notice = regeneration.notice(run_id) if run_id else ''
        if missing and not notice:
            notice = MISSING_REPORT if run_id else MISSING_REPORT + "，找不到可用于重新生成的任务记录。"
        self._nov_report_regeneration_notice.setText(notice)
        self._nov_report_regeneration_notice.setVisible(bool(notice))

    def _regenerate_selected_report(self):
        from vstacklens.desktop.report_regeneration import report_regeneration

        item = self._selected_report_item()
        if self._report_has_missing_file(item):
            self._v5_show_report_details = True
            self._nov_report_scroll.show()
            report_regeneration(self).start(self._regeneration_run_id(item))

    def _nov_report_result_text(self, item):
        if self._is_product_report_item(item):
            from vstacklens.desktop.product_evidence import target_evidence
            from vstacklens.desktop.product_inspection import execution_label

            run = self._integrated_report_runs[item.run_id]
            selected = self._product_scope_target_id
            target = next((t for t in run.get("targets", []) if t.get("target_id") == selected), None)
            if target is not None:
                view = target_evidence(run, selected, target["product"], customer_id=target.get("customer_id", ""))
                if view["error"]:
                    return view["error"]
                if view["summary"]["delivery_state"] == "diagnostic_only":
                    return "本目标仅失败诊断"
            return execution_label(run.get("state", ""))
        caliber = item.customer_caliber
        if "失败" in item.status or "取消" in item.status:
            return ui_text(item.status)
        if caliber and caliber.get("problem_count") is not None:
            return f"{caliber['problem_count']} 类问题，{caliber['affected_total']} 个涉及对象"
        return ui_text(item.status)

    def _nov_list_band(self,band):
        narrow=band in {'narrow','very_narrow','tiny'}
        if hasattr(self, "_nov_risk_scroll"):
            self._risk_relayout_details()
        for name in ('report_splitter','asset_splitter','_nov_environment_splitter'):
            splitter=getattr(self,name,None)
            if splitter is not None:
                splitter.setOrientation(Qt.Vertical if narrow else Qt.Horizontal)
                splitter.setSizes([340,300] if narrow else [700,600] if name == 'report_splitter' else [850,450])
    def _new_asset_page(self, legacy):
        page, box, head = page_shell("资产中心", legacy)
        self._nov_asset_page = page
        self._nov_asset_head = head
        self._nov_asset_kind = "HostSystem"
        self._nov_asset_limit = 50
        self._asset_history_banner = HistoryScopeBanner(lambda: self._return_to_latest())
        box.addWidget(self._asset_history_banner)
        self._nov_asset_types = ["HostSystem", "VirtualMachine", "ClusterComputeResource", "Datastore", "vCenter",
                                "products"]
        self._nov_asset_tabs = TextTabs(["ESXi 主机", "虚拟机", "集群", "存储", "vCenter", "NSX / AVI"])
        self._nov_asset_tabs.currentChanged.connect(self._nov_asset_tab_changed)
        box.addWidget(self._nov_asset_tabs)
        filters = QHBoxLayout()
        filters.addWidget(self.asset_cluster_filter)
        filters.addWidget(self.asset_search_input, 1)
        box.addLayout(filters)
        self.asset_table.currentCellChanged.disconnect()
        self.asset_table.currentCellChanged.connect(self._modern_asset_selected)
        self.asset_table.cellClicked.connect(self._modern_asset_selected)
        self.asset_table.cellDoubleClicked.connect(self._modern_asset_selected)
        self._nov_asset_sort_timer = QTimer(self)
        self._nov_asset_sort_timer.setSingleShot(True)
        self._nov_asset_sort_timer.timeout.connect(self._modern_asset_populate)
        self.asset_table.horizontalHeader().sortIndicatorChanged.connect(self._modern_asset_sort_changed)
        self.asset_table.setMinimumWidth(0)
        self.asset_table.setMinimumHeight(180)
        self.asset_table.setMaximumHeight(16777215)
        self.asset_table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self.asset_table.verticalScrollBar().valueChanged.connect(self._modern_asset_more)
        self._nov_asset_card = Card()
        self._nov_asset_scroll = scroll_detail(top_aligned_card(self._nov_asset_card))
        self.asset_splitter.addWidget(self.asset_table)
        self.asset_splitter.addWidget(self._nov_asset_scroll)
        self.asset_splitter.setSizes([850, 450])
        box.addWidget(self.asset_splitter, 1)
        self._nov_asset_scroll.hide()
        box.addWidget(self.asset_empty)
        self.asset_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.asset_table.customContextMenuRequested.connect(self._asset_context_menu)
        return page

    def _nov_asset_tab_changed(self,index):
        self._nov_asset_kind=self._nov_asset_types[index];self._nov_asset_limit=50;self._nov_asset_scroll.hide();self._modern_asset_populate()

    def _modern_asset_route(self,kind,name=None,key=None):
        self.go_to_module('asset_center');kind={'cpu':'ClusterComputeResource','memory':'ClusterComputeResource','certificate':'vCenter'}.get(kind,kind)
        if kind in self._nov_asset_types:self._nov_asset_tabs.setCurrentIndex(self._nov_asset_types.index(kind))
        self.asset_search_input.setText(name or '');self._modern_asset_populate()
        for r in range(self.asset_table.rowCount()):
            rec=self.asset_table.item(r,0).data(Qt.UserRole)
            if isinstance(rec,dict) and (rec.get('object_key')==key if key else rec.get('object_name')==name):self.asset_table.setCurrentCell(r,0);break

    def _modern_product_targets(self):
        return self._list_product_data()["targets"]

    def _modern_asset_populate(self):
        if not hasattr(self, '_nov_asset_page'):
            return
        from vstacklens.desktop.data3a2 import normalize_inventory
        from vstacklens.application.home_view import memory_bytes
        product_scope = bool(self.__dict__.get("_product_scope_target_id")) and not self._browse_field("run_id")
        if product_scope:
            self._nov_asset_kind = "products"
        kind = self._nov_asset_kind
        records = [] if product_scope else normalize_inventory(getattr(self, "_asset_records", []))
        model = self._list_result_model()
        hostmap = {r['object_key']: r for r in model.get('hosts', [])}
        clustermap = {r['key']: r for r in model.get('clusters', [])}
        target_records = [
            {'object_type': 'product', 'object_key': t.target_id, 'object_name': t.name, 'properties': {},
                'target': t} for t in self._modern_product_targets()]
        labels = ['ESXi 主机', '虚拟机', '集群', '存储', 'vCenter', 'NSX / AVI']
        for i, k in enumerate(self._nov_asset_types):
            count = len(target_records) if k == 'products' else sum(
                (r['object_type'] == k and (not r['properties'].get('is_template')) for r in records))
            caption = labels[i] + f' {count}'
            if k == 'VirtualMachine':
                templates = sum(r['object_type'] == k and bool(r['properties'].get('is_template')) for r in records)
                caption += f' 台（另有 {templates} 个模板）' if templates else ' 台'
            self._nov_asset_tabs.setTabText(i, caption)
            self._nov_asset_tabs.setTabToolTip(i, caption)
        blocked = self._nov_asset_tabs.blockSignals(True)
        try:
            for index in range(5):
                self._nov_asset_tabs.setTabVisible(index, not product_scope)
            self._nov_asset_tabs.setTabVisible(5, bool(target_records) or product_scope)
            self._nov_asset_tabs.setCurrentIndex(self._nov_asset_types.index(kind))
        finally:
            self._nov_asset_tabs.blockSignals(blocked)
        chosen = self.asset_cluster_filter.currentData()
        clusters = sorted(
            {r['properties'].get('cluster_name') for r in records if r['properties'].get('cluster_name')})
        self.asset_cluster_filter.blockSignals(True)
        self.asset_cluster_filter.clear()
        self.asset_cluster_filter.addItem('全部集群', '')
        for name in clusters:
            self.asset_cluster_filter.addItem(name, name)
        self.asset_cluster_filter.setCurrentIndex(max(0, self.asset_cluster_filter.findData(chosen)))
        self.asset_cluster_filter.blockSignals(False)
        self.asset_cluster_filter.setVisible(kind in {'HostSystem', 'VirtualMachine'})
        self.asset_search_input.setVisible(kind in {'HostSystem', 'VirtualMachine', 'Datastore', 'products'})
        query = self.asset_search_input.text().strip().casefold()
        selected = self.asset_table.currentItem()
        old = selected.data(Qt.UserRole) if selected else None
        key = old.get('object_key') if isinstance(old, dict) else None
        scroll = self.asset_table.verticalScrollBar().value()
        rows = target_records if kind == 'products' else [
            r for r in records if r['object_type'] == kind and (not r['properties'].get('is_template'))]
        rows = [
            r for r in rows
            if (
                not chosen or kind not in {'HostSystem', 'VirtualMachine'}
                or r['properties'].get('cluster_name') == chosen)
            and (not query or query in (r['object_name'] + ' ' + str(r.get('path', ''))).casefold())]
        if kind == 'VirtualMachine':
            rows.sort(
                key=lambda r: (r['properties'].get('power_state') != 'poweredOn',
                    -(r['properties'].get('storage_committed_bytes') or -1), r['object_name']))
        elif kind == 'Datastore':
            rows.sort(key=lambda r: -(r['properties'].get('used_percent') or -1))
        else:
            rows.sort(key=lambda r: (r['properties'].get('cluster_name') or '', r['object_name']))
        if kind == "VirtualMachine" and self.__dict__.get("_nov_vm_sort"):
            from vstacklens.desktop.inventory_display import vm_sort_key
            column, order = self._nov_vm_sort
            rows.sort(key=lambda record: vm_sort_key(record, column), reverse=order == Qt.DescendingOrder)
        self._nov_asset_all = rows
        if kind == 'VirtualMachine':
            if key is not None:
                position = next((index for index, record in enumerate(rows) if record['object_key'] == key), -1)
                self._nov_asset_limit = max(self._nov_asset_limit, position + 1)
            rows = rows[:self._nov_asset_limit]
        headers = {
            'HostSystem': ['主机', '型号', 'ESXi', 'Build', 'BIOS', 'CPU', '内存', '内存容量', '虚拟机 运行/全部', '已运行', '状态'],
            'VirtualMachine': ['虚拟机', '所在主机', '电源', '操作系统', 'vCPU', '内存', '磁盘', '快照'],
            'ClusterComputeResource': ['集群', 'HA', 'DRS', 'vSAN', '主机', '虚拟机', 'CPU', '内存', '一台主机故障后'],
            'Datastore': ['数据存储', '类型', '容量', '使用率', '主机', '虚拟机'], 'vCenter': ['vCenter', '版本', '数据中心', '证书到期'],
            'products': ['名称', '类型', '地址', '版本', '状态', '证书到期']}[kind]
        t = self.asset_table
        t.blockSignals(True)
        header_blocked = t.horizontalHeader().blockSignals(True)
        t.setSortingEnabled(False)
        t.setRowCount(0)
        t.clearSpans()
        t.setColumnCount(len(headers))
        t.setHorizontalHeaderLabels(headers)
        all_values = []
        group = None
        for rec in rows:
            p = rec['properties']
            name = rec['object_name']
            custom = []
            if kind == 'HostSystem':
                if p.get('cluster_name') != group:
                    group = p.get('cluster_name')
                    row(t, [group or '独立主机'], group=True)
                h = hostmap.get(rec['object_key'], {})
                m = memory_bytes(p)
                ratio = f"{h['vm_running']} / {h['vm_count']}" if h.get('vm_running') is not None and h.get(
                    'vm_count') is not None else p.get('vm_count')
                values = [name, str(p.get('host_model') or '').replace('PowerEdge ', '') or None,
                    p.get('esxi_version') or p.get('host_version'), p.get('esxi_build'), p.get('host_bios_version'),
                    p.get('cpu_usage_avg'), p.get('memory_usage_avg'), capacity(m, bytes_value=True) if m else None,
                    ratio,
                    f"{int(p['host_uptime_seconds'] // 86400)} 天" if p.get('host_uptime_seconds') is not None
                    else None, h.get('status') or ui_text(p.get('connection_state') or '资料不足')]
                custom = [(5, UsageCell(p.get('cpu_usage_avg'), 80)), (6, UsageCell(p.get('memory_usage_avg'), 70)),
                    (10,
                        status_badge(
                            {'P1': 'failed', 'P2': 'warning', 'ok': 'success'}.get(h.get('status_level'),
                            'unknown'), values[-1]))]
            elif kind == 'VirtualMachine':
                mem = p.get('vm_memory_configured_mb', p.get('memory_mb'))
                snaps = p.get('snapshots')
                days = p.get('snapshot_age_days_max')
                snap = f'{len(snaps)} 个，{days:g} 天' if snaps and days is not None else '—' if snaps == [] else None
                values = [name, p.get('host_name'), power_state(p.get('power_state')),
                    p.get('guest_os_actual') or p.get('guest_os_configured'), p.get('vcpu_count'),
                    f'{mem / 1024:g} GB' if mem is not None else None,
                    capacity(p.get('storage_committed_bytes'), bytes_value=True), snap]
                custom = [
                    (2, status_badge('success' if p.get('power_state') == 'poweredOn' else 'unknown', values[2]))]
            elif kind == 'ClusterComputeResource':
                c = clustermap.get(rec['object_key'], {})
                m = c.get('memory', {})
                vsan = True if c.get("vsan_enabled") else p.get("vsan_enabled")
                flags = (p.get("ha_enabled"), p.get("drs_enabled"), vsan)
                values = [name, *["已启用" if v is True else "未启用" if v is False else None for v in flags],
                    c.get('host_count', p.get('host_count')), c.get('vm_count'), c.get('cpu_percent'),
                    m.get('percent'), m.get('failure_percent')]
                for column, flag in enumerate(flags, 1):
                    state = "success" if flag is True else "warning" if flag is False else "unknown"
                    custom.append((column, status_badge(state, values[column] or "资料不足")))
                custom.extend((i, UsageCell(values[i], 90 if i == 8 else 70 if i == 7 else 80)) for i in (6, 7, 8))
            elif kind == 'Datastore':
                values = [name, datastore_type_label(p.get('datastore_type')), capacity(p.get('datastore_capacity_gb')),
                    p.get('used_percent'), p.get('datastore_host_count'),
                    sum(
                        (name in v['properties'].get('datastore_names', []) for v in records
                            if v['object_type'] == 'VirtualMachine'))]
                custom = [(3, UsageCell(p.get('used_percent'), 75))]
            elif kind == 'vCenter':
                values = [name,
                    'vCenter Server ' + str(p.get('version')) + (f"（{p['build']}）" if p.get('build') else '')
                    if p.get('version') else None, model.get('facts', {}).get('datacenters'),
                    next(
                        (r.get('expiry_date') for r in model.get('certificate_rows', [])
                            if r.get('object_type') == 'vCenter'), None)]
            else:
                target = rec['target']
                module = self._modern_target_module(target.target_id)
                values = [name, target.product.upper(), target.address, module.get('version') if module else None,
                    self._product_asset_state(target), None]
            i = row(t, values, rec)
            all_values.append(values)
            for col, widget in custom:
                t.setCellWidget(i, col, widget)
            if rec['object_key'] == key:
                t.setCurrentCell(i, 0)
        for col in range(len(headers)):
            t.setColumnHidden(col, col > 0 and (not any((v[col] not in (None, '', '—', '资料不足') for v in all_values))))
        if kind == "HostSystem":
            size_host_columns(t)
        else:
            t.setProperty("measureCellWidgets", False)
            t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        # Inventory is sorted once, before its existing display window is selected.
        # Native row sorting can rearrange cells while they are being rebuilt.
        t.setSortingEnabled(False)
        t.horizontalHeader().setSectionsClickable(kind == 'VirtualMachine')
        t.horizontalHeader().setSortIndicatorShown(kind == 'VirtualMachine')
        if kind == "VirtualMachine":
            column, order = self.__dict__.get("_nov_vm_sort", (0, Qt.AscendingOrder))
            t.horizontalHeader().setSortIndicator(column, order)
        t.horizontalHeader().blockSignals(header_blocked)
        t.blockSignals(False)
        t.verticalScrollBar().setValue(scroll)
        self.asset_empty.setVisible(not rows)
        self.asset_empty.setText('没有匹配的资产')
        self.asset_splitter.setVisible(bool(rows))
        self._nov_asset_head.set_subtitle(
            local_time(model.get('timestamp', ''))[5:] + ' 采集' if model.get('timestamp') else '')
        self._modern_asset_columns()
        refreshing_product = kind == "products" and not self._nov_asset_scroll.isHidden()
        if refreshing_product and not self.__dict__.get("_pending_product_route"):
            self._modern_asset_selected()

    def _modern_asset_sort_changed(self, column, order):
        if self._nov_asset_kind != "VirtualMachine" or self.asset_table.signalsBlocked():
            return
        self._nov_vm_sort = (column, order)
        self._nov_asset_sort_timer.start(0)

    def _modern_asset_more(self,value):
        bar=self.asset_table.verticalScrollBar()
        if self._nov_asset_kind=='VirtualMachine' and value==bar.maximum() and value>0 and self._nov_asset_limit<len(getattr(self,'_nov_asset_all',[])):
            self._nov_asset_limit+=50;self._modern_asset_populate()

    def _modern_asset_columns(self):
        if self._nov_asset_kind != 'HostSystem':
            return
        model = self._list_result_model()
        band = getattr(self, '_ui_band', 'wide')
        detail = self._nov_asset_scroll.isVisible()
        for col, key in ((1, 'host_model'), (2, 'esxi_version'), (3, 'esxi_build'), (4, 'host_bios_version'),
            (7, 'host_memory_bytes'), (9, 'host_uptime_seconds')):
            self.asset_table.setColumnHidden(col,
                not model.get('visible_host_columns', {}).get(key, False)
                or (col in (3, 4) and (band != 'wide' or detail))
                or (col in (7, 9) and (band in {'very_narrow', 'tiny'} or detail)))

    def _modern_asset_selected(self, *args):
        item = self.asset_table.currentItem()
        record = item.data(Qt.UserRole) if item else None
        if not isinstance(record, dict):
            return
        if args and record == self.__dict__.get("_nov_asset_selected") and self._nov_asset_scroll.isVisible():
            return
        self._remember_product_position()
        self._nov_asset_selected = record
        clear(self._nov_asset_card.box)
        self._nov_asset_card.box.addWidget(label(record["object_name"], "detail"))
        if record["object_type"] == "product":
            self._modern_product_detail(record["target"])
        else:
            self._modern_inventory_detail(record)
        actions = QHBoxLayout()
        actions.addWidget(action("相关问题", lambda: self._modern_asset_risk(record), quiet=True))
        actions.addWidget(action("关闭", self._close_modern_asset_detail, quiet=True))
        actions.addStretch()
        self._nov_asset_card.box.addLayout(actions)
        self._nov_asset_scroll.show()
        self._modern_asset_columns()

    def _close_modern_asset_detail(self):
        self._nov_asset_scroll.hide()
        self._modern_asset_columns()

    def _remember_product_position(self):
        from shiboken6 import isValid
        panel = self.__dict__.pop("_product_evidence_panel", None)
        if panel is not None and isValid(panel):
            panel.remember(self._nov_asset_scroll.verticalScrollBar().value())

    def _product_view_key(self, target_id):
        return (
            self._db_path().resolve(), self.__dict__.get("_environment_group_key"),
            self._browse_field("run_id"), target_id,
        )

    def _modern_product_detail(self, target):
        from vstacklens.application.report_names import archive_address
        from vstacklens.desktop.product_evidence import ProductEvidencePanel, target_evidence

        runs = self._list_product_data()["runs"]
        history = NoWheelComboBox()
        self._asset_product_history = history
        eligible = {}
        for run_id, run in runs.items():
            if any(t.get("target_id") == target.target_id for t in run.get("targets", [])):
                eligible[run_id] = run
                stamp = local_time(run.get("finished_at") or run.get("created_at"))
                history.addItem(stamp + " · " + self._short_task(run_id), run_id)
                history.setItemData(history.count() - 1, run_id, Qt.ToolTipRole)
        key = self._product_view_key(target.target_id)
        choices = self.__dict__.setdefault("_asset_product_runs", {})
        requested = self.__dict__.get("_explicit_product_history")
        if requested and requested[0] == target.target_id and requested[1]:
            index = history.findData(requested[1])
        else:
            index = max(0, history.findData(choices.get(key))) if eligible else -1
        history.setCurrentIndex(index)
        history.currentIndexChanged.connect(
            lambda _: self._nov_select_product_history(target.target_id, history.currentData())
        )
        run_id = history.currentData()
        run = eligible.get(run_id)
        self._nov_asset_card.box.addWidget(label("检查记录", "muted"))
        self._nov_asset_card.box.addWidget(history)
        if run is None:
            self._nov_product_run_id = None
            self._nov_asset_card.box.addWidget(label("当次目标记录不足" if requested and requested[1] else "尚无巡检记录"))
            return
        choices[key] = run_id
        self._nov_product_run_id = run_id
        view = target_evidence(run, target.target_id, target.product, customer_id=getattr(target, "customer_id", ""))
        snapshot = view["snapshot"]
        self._nov_asset_card.box.addWidget(kv([
            ("当次目标", snapshot.get("name")), ("地址", archive_address(snapshot.get("host"), snapshot.get("port"))),
            ("版本", view["module"].get("version")), ("客户", snapshot.get("customer_name")),
        ]))
        states = self.__dict__.setdefault("_asset_product_states", {})
        state = states.setdefault((key, run_id), {})
        panel = ProductEvidencePanel(self, view, state)
        self._product_evidence_panel = panel
        self._nov_asset_card.box.addWidget(panel)

        panel.restore_position(self._nov_asset_scroll.verticalScrollBar())


    def _product_asset_state(self, target):
        from vstacklens.desktop.product_evidence import target_evidence

        runs = self._list_product_data()["runs"]
        run = next((
            current for current in runs.values()
            if any(t.get("target_id") == target.target_id for t in current.get("targets", []))
        ), None)
        if run is None:
            return "未巡检"
        view = target_evidence(run, target.target_id, target.product, customer_id=getattr(target, "customer_id", ""))
        if view["error"]:
            return view["error"]
        summary = view["summary"]
        if summary["delivery_state"] == "diagnostic_only":
            return "仅失败诊断"
        if summary["collection_state"] == "failed":
            return "采集失败"
        if summary["collection_state"] == "cancelled":
            return "已取消"
        if not summary["valid_data"]:
            return "资料不足"
        return "已完成" if summary["collection_state"] == summary["analysis_state"] == "completed" else "部分完成"

    def _modern_inventory_detail(self, record):
        from vstacklens.application.home_view import memory_bytes

        props = record["properties"]
        kind = record["object_type"]
        state = power_state(props.get("power_state")) if kind == "VirtualMachine" else props.get("connection_state")
        version = str(props.get("esxi_version") or props.get("host_version") or "")
        if props.get("esxi_build"):
            version += f"（{props['esxi_build']}）"
        uptime = props.get("host_uptime_seconds")
        started = None
        if uptime is not None:
            started = f"{int(uptime // 86400)} 天"
            if props.get("host_boot_time"):
                started += f"，{local_time(props['host_boot_time'])[:10]} 启动"
        entries = [("集群", props.get("cluster_name")), ("状态", ui_text(state) if state else None),
                   ("ESXi", version), ("已运行", started)]
        evidence = [(key, value) for key, value in entries if value not in (None, "", "—", "资料不足")]
        if evidence:
            self._nov_asset_card.box.addWidget(kv(evidence))
        if kind == "HostSystem":
            memory = memory_bytes(props)
            cpu = str(props.get("host_cpu_model") or "").replace("(R)", "").replace(" CPU", "")
            model = " ".join(str(part) for part in (props.get("host_vendor"), props.get("host_model")) if part)
            hardware = [
                ("型号", model), ("序列号", props.get("host_serial_number")), ("BIOS", props.get("host_bios_version")),
                ("CPU", cpu), ("内存", capacity(memory, bytes_value=True) if memory is not None else None),
                ("vCPU 分配", host_allocation(props)),
            ]
            known = [(key, value) for key, value in hardware if value not in (None, "", "—", "资料不足")]
            if known:
                self._nov_asset_card.box.addWidget(label("硬件", "muted"))
                self._nov_asset_card.box.addWidget(kv(known))
            self._host_nic_details(props.get("physical_nic_details") or [])
        elif kind == "vCenter":
            self._nov_asset_card.box.addWidget(label("授权", "muted"))
            for license_row in self._list_result_model().get("licenses", []):
                self._nov_asset_card.box.addWidget(kv([
                    ("授权", license_row.get("name")), ("期限", license_row.get("expiry_date")),
                ]))

    def _host_nic_details(self, nics):
        rows = []
        for nic in nics:
            state = nic.get("link_state")
            if state not in {"up", "down"}:
                connected = nic.get("link_up")
                state = "up" if connected is True else "down" if connected is False else None
            speed = next((
                nic[key] for key in ("actual_speed_mb", "link_speed_mbps", "speed_mbps") if nic.get(key) is not None
            ), None)
            status = {"up": "已连接", "down": "未连接"}.get(state)
            values = [nic.get("device") or nic.get("name"), f"{speed:g} Mbps" if isinstance(speed, (int, float)) else
                      speed, status]
            if any(value is not None for value in values):
                rows.append(values)
        if not rows:
            return
        self._nov_asset_card.box.addWidget(label("物理网卡", "muted"))
        table = table_for(self, ["名称", "速率", "链路"])
        table.setProperty("measureCellWidgets", True)
        for values in rows:
            index = row(table, values)
            if values[2]:
                state = "success" if values[2] == "已连接" else "warning"
                table.setCellWidget(index, 2, status_badge(state, values[2]))
        for column in range(3):
            table.setColumnHidden(column, all(values[column] in (None, "") for values in rows))
        table_height(table)
        self._nov_asset_card.box.addWidget(table)

    def _modern_target_module(self, target_id, run_id=None):
        runs = self._list_product_data()["runs"]
        for run in ([runs.get(run_id, {})] if run_id else runs.values()):
            for module in run.get("modules", []):
                if module.get("target_id") == target_id:
                    return module
        return {}

    def _nov_select_product_history(self, target_id, run_id):
        if not run_id:
            return
        self._explicit_product_history = (target_id, run_id)
        self._nov_product_run_id = run_id
        self._modern_asset_selected()
        self._sync_history_banners()
        if self.__dict__.get("_product_scope_target_id"):
            self._modern_risk_populate()

    def _modern_asset_risk(self,rec):
        self.go_to_module('risk_center');self.risk_keyword_input.setText(rec['object_name'])

    def _asset_context_menu(self, point):
        item = self.asset_table.currentItem()
        record = item.data(Qt.UserRole) if item else None
        menu = QMenu(self.asset_table)
        selected = menu.addAction("复制选中内容", self._asset_copy_selected)
        selected.setEnabled(isinstance(record, dict))
        if isinstance(record, dict) and record == self.__dict__.get("_nov_asset_selected"):
            full = json.dumps(record, ensure_ascii=False, default=str)
            menu.addAction("复制完整记录", lambda: QApplication.clipboard().setText(full))
        menu.exec(self.asset_table.viewport().mapToGlobal(point))

    def _new_environment_page(self,legacy):
        page, box, head = page_shell('环境档案', legacy)
        self._nov_environment_page = page
        head.add_action(action('登记环境', lambda: self._edit_environment(None), primary=True))
        more = action('更多', quiet=True)
        menu = QMenu(more)
        menu.addAction('启用产品档案', self._enable_product_archive)
        more.setMenu(menu)
        head.add_action(more)
        self._nov_environment_card = Card()
        self._nov_environment_scroll = scroll_detail(top_aligned_card(self._nov_environment_card))
        self._nov_environment_splitter = QSplitter(Qt.Horizontal)
        self._nov_environment_splitter.addWidget(self.environment_table)
        self._nov_environment_splitter.addWidget(self._nov_environment_scroll)
        box.addWidget(self._nov_environment_splitter, 1)
        box.addWidget(self.environment_empty)
        self.environment_table.setMinimumWidth(0)
        self.environment_table.setMaximumHeight(16777215)
        self.environment_table.setMinimumHeight(180)
        form=self.environment_archive_form
        for widget in (self.environment_customer_input, self.environment_site_input):
            form.setRowVisible(widget, False)
        for field,title in ((self.environment_name_input,'名称'),(self.environment_address_input,'管理地址'),
            (self.environment_username_input,'用户名')):
            lab=form.labelForField(field)
            if lab:
                lab.setText(title)
        for lab in self.environment_editor.findChildren(QLabel):
            if lab.text().startswith('不保存密码'):
                lab.setText('不保存密码。')
        return page

    def _modern_environment_table(self):
        if not hasattr(self,'_nov_environment_page'):return
        t=self.environment_table;t.setSortingEnabled(False);t.setHorizontalHeaderLabels(['名称','产品','地址','版本','最近巡检','最近结论','档案']);t.setColumnHidden(6,True)
        for r in range(t.rowCount()):
            key=t.item(r,0).data(Qt.UserRole);env=next((e for e in self._display_archives if e.environment_id==key),None)
            if not env:continue
            values=[env.name+('（已停用）' if not env.enabled else ''),{'vcenter':'vCenter / vSAN','nsx':'NSX','avi':'AVI'}.get(getattr(env,'product','vcenter'),getattr(env,'product','vcenter')),env.address,getattr(self,'_nov_archive_versions',{}).get(key),local_time(env.last_collected_at),archive_conclusion(env.collection_result)]
            for c,value in enumerate(values):t.item(r,c).setText(metadata_text(value))
        t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch);t.setSortingEnabled(True);self._modern_environment_selected()

    def _environment_selected(self,*args):
        from vstacklens.desktop.environment_archive import EnvironmentArchiveMixin
        EnvironmentArchiveMixin._environment_selected(self,*args)
        if hasattr(self,'_nov_environment_page'):self._modern_environment_selected()

    def _modern_environment_selected(self):
        env = self._selected_environment()
        self._nov_environment_card.setVisible(env is not None)
        if env is None:
            return
        box = self._nov_environment_card.box
        clear(box)
        product = getattr(env, "product", "vcenter")
        names = {"vcenter": "vCenter / vSAN", "nsx": "NSX", "avi": "AVI"}
        versions = getattr(self, "_nov_archive_versions", {})
        box.addWidget(label(env.name, "detail"))
        fields = [
            ("产品", names.get(product)), ("地址", env.address), ("版本", versions.get(env.environment_id)),
            ("用户名", env.username), ("最近巡检", local_time(env.last_collected_at)),
            ("最近结论", archive_conclusion(env.collection_result)),
        ]
        box.addWidget(kv(fields))
        actions = QHBoxLayout()
        if product == "vcenter":
            actions.addWidget(action(
                "开始巡检", lambda: self._enter_selected_environment("inspection_center"), primary=True,
            ))
        actions.addWidget(action("编辑资料", self._edit_selected_environment))
        actions.addWidget(action("停用" if env.enabled else "启用", self._toggle_environment, quiet=True))
        actions.addStretch()
        box.addLayout(actions)
        if product == "vcenter":
            box.addWidget(label("查看结果", "muted"))
            links = QHBoxLayout()
            for title, module in (("风险", "risk_center"), ("资产", "asset_center"),
                                  ("历史对比", "history_compare"), ("报告", "report_center")):
                links.addWidget(action(title, lambda _checked=False, key=module: self._enter_selected_environment(key),
                                       quiet=True))
            links.addStretch()
            box.addLayout(links)
            box.addWidget(label("最近巡检", "muted"))
            table = table_for(self, ["时间", "结论", "问题"])
            archives = getattr(self, "_home_data", {}).get("archive_metadata", {})
            for entry in archives.get(env.environment_id, {}).get("recent", []):
                health = ui_text(entry["health"])
                row(table, [local_time(entry["time"])[5:], health, entry["count"]])
            table_height(table)
            box.addWidget(table)
        else:
            box.addWidget(kv([("巡检方式", f"和 vCenter 一起巡检，在标准巡检里勾选 {product.upper()} 并输入密码。")]))
            box.addWidget(action(
                "查看巡检记录", lambda: self._show_product_results(target_id=env.environment_id), quiet=True,
            ))
        box.addStretch()

    def _show_environment_history(self):
        if hasattr(self,'_nov_environment_page'):
            env=self._selected_environment()
            if env:self._select_workbench_environment(env.environment_id)
            self.go_to_module('inspection_center')
            if hasattr(self,'_nov_inspection_tabs'):self._nov_inspection_tabs.setCurrentIndex(4)
            return
        from vstacklens.desktop.environment_archive import EnvironmentArchiveMixin
        return EnvironmentArchiveMixin._show_environment_history(self)


    def _show_product_results(self, target_id=None, run_id=None):
        if not hasattr(self, "_nov_asset_page"):
            from vstacklens.desktop.product_inspection import ProductInspectionMixin
            return ProductInspectionMixin._show_product_results(self, target_id, run_id)
        if run_id is not None and target_id is None:
            run = self._product_data.get("runs", {}).get(run_id) or {}
            candidates = [t for t in run.get("targets", []) if t.get("product") in {"nsx", "avi"}]
            target_id = candidates[0]["target_id"] if candidates else None
        # A request for the already visible result can be coalesced without a
        # refresh callback. Keep its panel registered until selection rebuilds it.
        selected = self.__dict__.get("_nov_asset_selected") or {}
        same_result = (target_id is not None and run_id is not None
                       and self.__dict__.get("_product_scope_target_id") == target_id
                       and selected.get("object_key") == target_id
                       and self.__dict__.get("_nov_product_run_id") == run_id)
        if not same_result:
            self._remember_product_position()
        self._explicit_product_history = (target_id, run_id) if run_id else None
        self._nov_product_run_id = run_id
        self._product_result_run_id = run_id
        if target_id:
            self._keep_inspection_target = True
            self._product_scope_target_id = target_id
            self._set_workbench_group(None)
            self._sync_environment_tabs()
        self._pending_product_route = (target_id, run_id)
        self._modern_asset_route("products")
        same_snapshot = self._desktop_refresh_request() == self._data_refresh_last
        if same_snapshot and target_id and not self._browse_field("run_id"):
            records = self._group_product_data()["runs"]
            saved = records.get(run_id) if run_id else next(iter(records.values()), None)
            if saved and any(item.get("target_id") == target_id for item in saved.get("targets", [])):
                # The visible selection can change while the database and browse
                # scope stay identical. No refresh callback is due in that case.
                self._finish_product_route()
                return
        self._refresh_all_data()

    def _finish_product_route(self):
        target_id, run_id = self._pending_product_route
        self._explicit_product_history = (target_id, run_id) if run_id else None
        self._nov_product_run_id = run_id
        self._pending_product_route = None
        if not target_id and run_id:
            run = self._group_product_data()["runs"].get(run_id) or {}
            target_id = next((
                entry.get("target_id") for entry in run.get("targets", []) if entry.get("product") in {"nsx", "avi"}
            ), None)
        if run_id and not target_id:
            self._nov_asset_scroll.hide()
            return
        for index in range(self.asset_table.rowCount()):
            cell = self.asset_table.item(index, 0)
            record = cell.data(Qt.UserRole) if cell else None
            if not isinstance(record, dict) or record.get("object_type") != "product":
                continue
            if target_id is None or record["object_key"] == target_id:
                self.asset_table.setCurrentCell(index, 0)
                self._modern_asset_selected()
                self._sync_history_banners()
                self._modern_risk_populate()
                return
