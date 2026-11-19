"""Desktop history browsing and guarded comparison export."""
from __future__ import annotations

from pathlib import Path
from datetime import datetime
from uuid import uuid4
import json
import sqlite3

from PySide6.QtCore import Qt,QThread,Signal
from PySide6.QtWidgets import QWidget,QVBoxLayout,QHBoxLayout,QGridLayout,QStackedWidget,QHeaderView,QTableWidgetItem
from vstacklens.desktop.ui_components import Card,TextTabs,TrendPlot,action,label
from vstacklens.desktop.home_page import clear,row,table_for
from vstacklens.desktop.presentation import local_time,object_name
from vstacklens.application.home_view import category_changes,date_value


FIELDS=('host_boot_time','is_template','ha_enabled','drs_enabled','evc_enabled','used_percent')


def _inventory(conn,run_id):
    expressions=','.join("COALESCE(json_extract(properties_json,'$.properties.%s'),json_extract(properties_json,'$.%s')) AS %s" % (k,k,k) for k in FIELDS)
    values=conn.execute('SELECT object_type,object_key,object_name,path,'+expressions+' FROM inventory_objects WHERE run_id=?',(run_id,)).fetchall()
    return {(r['object_type'],r['object_key']):dict(r) for r in values
            if not (r['object_type']=='VirtualMachine' and r['is_template']==1)}


def history_view_payload(service, request, comparison, home_view, *, environment_group=None):
    """Project the selected pair on a worker after validating its frozen read scope."""
    result = {
        "state": comparison.state,
        "baseline_run_id": comparison.baseline_run_id,
        "comparison_run_id": comparison.comparison_run_id,
        "category": None,
        "asset_rows": [],
        "asset_numbers": {"new_vm": None, "removed_vm": None, "restarts": None, "cluster_changes": None},
        "trends": home_view.get("trends", []),
        "trend_cards": home_view.get("trend_cards", []),
        "forecasts": home_view.get("forecasts", []),
        "run_labels": {},
    }
    points = {point["run_id"]: point for point in result["trends"]}
    for option in comparison.run_options:
        point = points.get(option.run_id, {})
        suffix = "资料不足"
        if point.get("early"):
            suffix = "早期巡检"
        elif point.get("problem_count") is not None:
            suffix = f"{point['problem_count']} 类问题"
        result["run_labels"][option.run_id] = local_time(option.timestamp, compact=True) + " · " + suffix
    first, second = comparison.baseline_run_id, comparison.comparison_run_id
    if not first or not second or first == second or comparison.state in {"environment_mismatch", "run_unavailable"}:
        return result
    path = Path(request.db_path).resolve()
    with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as conn:
        conn.row_factory = sqlite3.Row
        pair = _selected_pair(conn, path, request.environment_id, environment_group, first, second)
        if pair is None:
            result["state"] = "environment_mismatch"
            return result
        previous_stamp = date_value(pair[first]["stamp"])
        before, after = _inventory(conn, first), _inventory(conn, second)
    if comparison.state != "legacy_caliber":
        old = service.get_customer_caliber(path, first)
        new = service.get_customer_caliber(path, second)
        if old.get("state") == "complete" and new.get("state") == "complete":
            result["category"] = category_changes(new, old)
    _fill_asset_changes(result, before, after, previous_stamp)
    return result


def _selected_pair(conn, path, environment_id, group, first, second):
    if not first or not second or first == second:
        return None
    from vstacklens.db.inspection_scope import NON_DIAGNOSTIC_RUN

    rows = conn.execute(
        "SELECT r.run_id,r.vcenter_id,r.run_status,r.current_stage,COALESCE(r.finished_at,r.updated_at,r.created_at) "
        f"AS stamp FROM inspection_runs r WHERE r.run_id IN (?,?) AND ({NON_DIAGNOSTIC_RUN})",
        (first, second),
    ).fetchall()
    if len(rows) != 2 or any(row["run_status"] != "success" or row["current_stage"] == "connection_failed"
                             for row in rows):
        return None
    if group is None:
        if any(row["vcenter_id"] != environment_id for row in rows):
            return None
    elif group.db_path != path or any(
        row["vcenter_id"] not in group.member_ids or not group.contains(row["run_id"]) for row in rows
    ):
        return None
    from vstacklens.reports.history_compare import INSTANCE_UUID_PATTERN

    identities = {
        row[0].strip().lower()
        for row in conn.execute(
            "SELECT object_key FROM inventory_objects WHERE object_type='vCenter' AND run_id IN (?,?)",
            (first, second),
        )
        if INSTANCE_UUID_PATTERN.fullmatch(str(row[0] or "").strip())
    }
    if len(identities) > 1:
        return None
    return {row["run_id"]: row for row in rows}


def _fill_asset_changes(result, before, after, previous_stamp):
    old_keys, new_keys = set(before), set(after)
    added, removed = new_keys - old_keys, old_keys - new_keys
    numbers = result["asset_numbers"]
    numbers["new_vm"] = sum(key[0] == "VirtualMachine" for key in added)
    numbers["removed_vm"] = sum(key[0] == "VirtualMachine" for key in removed)
    rows = result["asset_rows"]

    def append(change, key, detail, source):
        rows.append({
            "change": change, "kind": key[0], "name": source[key]["object_name"], "detail": detail, "identity": key,
        })

    for keys, source, change in ((added, after, "新增"), (removed, before, "移除")):
        for key in sorted(keys):
            append(change, key, source[key]["path"] or "", source)
    hosts = [record for record in after.values() if record["object_type"] == "HostSystem"]
    restart_unknown = previous_stamp is None or not hosts or any(date_value(r["host_boot_time"]) is None for r in hosts)
    restarts = 0
    clusters_changed = 0
    known_cluster_pairs = 0
    for key in sorted(old_keys & new_keys):
        old, new = before[key], after[key]
        if key[0] == "HostSystem":
            boot = date_value(new["host_boot_time"])
            if boot and previous_stamp and boot > previous_stamp:
                restarts += 1
                append("变化", key, local_time(new["host_boot_time"]) + " 重启", after)
        elif key[0] == "ClusterComputeResource":
            changes = []
            for attribute, title in (("ha_enabled", "HA"), ("drs_enabled", "DRS"), ("evc_enabled", "EVC")):
                if old[attribute] is None or new[attribute] is None:
                    continue
                known_cluster_pairs += 1
                if old[attribute] != new[attribute]:
                    initial = "已启用" if old[attribute] else "未启用"
                    final = "已启用" if new[attribute] else "未启用"
                    changes.append(f"{title} {initial} → {final}")
            if changes:
                clusters_changed += 1
                append("变化", key, "；".join(changes), after)
        elif key[0] == "Datastore":
            initial, final = old["used_percent"], new["used_percent"]
            if isinstance(initial, (int, float)) and isinstance(final, (int, float)) and initial != final:
                append("变化", key, f"使用率 {initial:g}% → {final:g}%", after)
    numbers["restarts"] = None if restart_unknown else restarts
    numbers["cluster_changes"] = clusters_changed if known_cluster_pairs else None
    rows.sort(key=lambda item: ({"变化": 0, "新增": 1, "移除": 2}[item["change"]], item["kind"], item["name"]))
    result["asset_state"] = "ready"
    result["vm_delta"] = numbers["new_vm"] - numbers["removed_vm"]


class ComparisonExportWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, db, environment_id, baseline, current, report_root, parent=None, *, group_key=None):
        super().__init__(parent)
        self.db = Path(db).resolve()
        self.environment_id = environment_id
        self.baseline = baseline
        self.current = current
        self.report_root = Path(report_root)
        self.group_key = group_key

    def run(self):
        from vstacklens.application.connection_probe import redact_sensitive
        from vstacklens.reports.comparison_report import export_comparison_report

        try:
            suffix = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid4().hex[:8]
            result = export_comparison_report(
                self.db, self.environment_id, self.baseline, self.current,
                self.report_root / ("compare-" + suffix), group_key=self.group_key,
            )
            self.completed.emit(result)
        except Exception as exc:
            self.failed.emit(redact_sensitive(str(exc)))


class NovemberHistoryMixin:
    def _new_history_page(self,legacy):
        from vstacklens.desktop.widgets import PageHeader
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(18, 14, 18, 24)
        box.setSpacing(12)
        legacy.setParent(page)
        legacy.hide()
        self._nov_history_legacy = legacy
        head = PageHeader('历史对比')
        self._nov_history_export = action('导出对比报告', self._nov_history_export_start, primary=True)
        head.add_action(self._nov_history_export)
        self.history_baseline_report.setText('打开上次报告')
        self.history_comparison_report.setText('打开这次报告')
        for control in (self.history_baseline_report, self.history_comparison_report):
            control.setObjectName('quietButton')
            head.add_action(control)
        box.addWidget(head)
        self._nov_history_file_notice = label('')
        self._nov_history_file_notice.setWordWrap(True)
        self._nov_history_file_notice.hide()
        self._nov_history_file_notice.setTextFormat(Qt.PlainText)
        self._nov_history_report_buttons = {}
        report_notice = QHBoxLayout()
        report_notice.addWidget(self._nov_history_file_notice, 1)
        for key, caption in (('baseline_run_id', '上次'), ('comparison_run_id', '这次')):
            control = action('重新生成' + caption + '报告',
                lambda _checked=False, side=key: self._regenerate_history_report(side))
            control.hide()
            self._nov_history_report_buttons[key] = control
            report_notice.addWidget(control)
        box.addLayout(report_notice)
        self._nov_history_tabs = TextTabs(['两次对比', '资产变化', '长期趋势'])
        box.addWidget(self._nov_history_tabs)
        self._nov_history_selector = QWidget()
        selectors = QHBoxLayout(self._nov_history_selector)
        selectors.setContentsMargins(0, 0, 0, 0)
        selectors.addWidget(label('上次', 'muted'))
        selectors.addWidget(self.baseline_run_combo, 1)
        selectors.addWidget(label('→'))
        selectors.addWidget(label('这次', 'muted'))
        selectors.addWidget(self.comparison_run_combo, 1)
        box.addWidget(self._nov_history_selector)
        self._nov_history_stack = QStackedWidget()
        box.addWidget(self._nov_history_stack, 1)
        first = QWidget()
        fv = QVBoxLayout(first)
        fv.setContentsMargins(0, 0, 0, 0)
        fv.setSpacing(12)
        self._nov_history_numbers = Card()
        self._nov_history_number_line = QHBoxLayout()
        self._nov_history_numbers.box.addLayout(self._nov_history_number_line)
        fv.addWidget(self._nov_history_numbers)
        self._nov_history_risks = table_for(self, ['等级', '问题', '涉及', '比上次'])
        self._nov_history_risks.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        self._nov_history_risks.setMaximumHeight(16777215)
        fv.addWidget(self._nov_history_risks, 1)
        self._nov_history_stack.addWidget(first)
        second = QWidget()
        sv = QVBoxLayout(second)
        sv.setContentsMargins(0, 0, 0, 0)
        sv.setSpacing(12)
        self._nov_asset_numbers = Card()
        self._nov_asset_number_line = QHBoxLayout()
        self._nov_asset_numbers.box.addLayout(self._nov_asset_number_line)
        sv.addWidget(self._nov_asset_numbers)
        self.history_asset_list.setHorizontalHeaderLabels(['变化', '对象类型', '对象', '说明'])
        self.history_asset_list.setMaximumHeight(16777215)
        self.history_asset_list.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        sv.addWidget(self.history_asset_list, 1)
        pager = QHBoxLayout()
        pager.addWidget(self.history_asset_page_label, 1)
        for control,delta in ((self.history_asset_prev,-1),(self.history_asset_next,1)):
            try:control.clicked.disconnect()
            except (RuntimeError,TypeError):pass
            control.clicked.connect(lambda _checked=False, d=delta: self._nov_history_asset_page(d))
            pager.addWidget(control)
        sv.addLayout(pager)
        self._nov_history_stack.addWidget(second)
        trend = QWidget()
        self._nov_trend_grid = QGridLayout(trend)
        self._nov_trend_grid.setContentsMargins(0, 0, 0, 0)
        self._nov_trend_grid.setSpacing(12)
        scroll = self._scroll_page(trend)
        self._nov_history_stack.addWidget(scroll)
        self._nov_history_tabs.currentChanged.connect(self._nov_history_tab_changed)
        self._nov_history_message = label('资料不足', 'muted')
        box.addWidget(self._nov_history_message)
        self._nov_history_view = {}
        self._nov_asset_page_index = 0
        return page

    def _nov_history_tab_changed(self,index):
        self._nov_history_stack.setCurrentIndex(index)
        self._nov_history_selector.setVisible(index < 2)
        self._nov_history_export.setVisible(index<2)
        self.history_baseline_report.setVisible(index < 2)
        self.history_comparison_report.setVisible(index < 2)
        self._sync_history_report_actions()

    @staticmethod
    def _nov_counts(layout,values):
        clear(layout)
        for title,value,suffix in values:
            col=QVBoxLayout();number=label('资料不足' if value is None else str(value)+suffix,'stat',True)
            if value==0:number.setProperty('foreground','subtext')
            col.addWidget(number);col.addWidget(label(title,'muted'));layout.addLayout(col,1)

    def _nov_history_refresh(self,result):
        if not hasattr(self, '_nov_history_stack'):
            return
        view = getattr(result, 'history_view', None) or {}
        self._nov_history_view = view
        comparison=result.history_comparison
        labels=view.get('run_labels',{})
        for combo in (self.baseline_run_combo,self.comparison_run_combo):
            for i in range(combo.count()):
                key=combo.itemData(i)
                if key in labels:
                    combo.setItemText(i, labels[key])
        category=view.get('category')
        captions=[('新增','new'),('已解决','resolved'),('变差','worse'),('改善','better'),('未变化','unchanged')]
        self._nov_counts(self._nov_history_number_line,
            [(name, category.get(key) if category else None, ' 类') for name,
                key in captions] + [('虚拟机增减', view.get('vm_delta'), ' 台')])
        table = self._nov_history_risks
        table.setRowCount(0)
        for item in (category or {}).get('rows',[]):
            r = row(table,
                [item.get('priority') or '—', item['title'],
                    '资料不足' if item.get('count') is None else str(item['count']) + ' 个',
                    item.get('change_text', '')], item['key'])
            if item.get('resolved'):
                for c in range(table.columnCount()):
                    table.item(r, c).setData(Qt.UserRole + 1, 'resolved')
        table.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
        # New page has no row detail modal and no '查看' column.
        values = view.get('asset_numbers', {})
        self._nov_counts(self._nov_asset_number_line,
            [(name, values.get(key), '') for name,
                key in [('虚拟机新增', 'new_vm'), ('虚拟机移除', 'removed_vm'), ('主机重启', 'restarts'),
                    ('集群配置变化', 'cluster_changes')]])
        self._nov_history_asset_page(0)
        self._nov_history_message.setVisible(category is None and self._nov_history_tabs.currentIndex()==0)
        self._nov_history_message.setText('早期巡检，资料不足' if comparison.state=='legacy_caliber' else '资料不足')
        self._nov_history_export.setEnabled(
            comparison.state == 'ready'
            and self.baseline_run_combo.currentData() != self.comparison_run_combo.currentData())
        self._sync_history_report_actions(comparison)
        self._nov_history_trends(view)

    def _history_report_formats(self, run_id):
        from vstacklens.desktop.report_regeneration import report_regeneration

        formats = self._desktop_report_formats.get(run_id, {})
        generated = report_regeneration(self).formats(run_id)
        return {name: path for name, path in {**formats, **generated}.items()
                if path and Path(path).is_file()}

    def _sync_history_report_actions(self, comparison=None):
        from vstacklens.desktop.report_regeneration import MISSING_REPORT, report_regeneration

        if not hasattr(self, '_nov_history_report_buttons'):
            return
        if comparison is None:
            comparison = self._history_comparison
        regeneration = report_regeneration(self)
        visible = self._nov_history_tabs.currentIndex() < 2
        notices = []
        for key, caption, open_button in (
            ('baseline_run_id', '上次', self.history_baseline_report),
            ('comparison_run_id', '这次', self.history_comparison_report),
        ):
            run_id = getattr(comparison, key, None)
            available = self._history_report_formats(run_id)
            missing = bool(run_id and not available)
            open_button.setEnabled(bool(available))
            open_button.setToolTip(MISSING_REPORT if missing else '')
            control = self._nov_history_report_buttons[key]
            control.setVisible(visible and missing)
            control.setEnabled(missing and regeneration.active is None)
            notice = regeneration.notice(run_id) or (MISSING_REPORT if missing else '')
            if notice:
                notices.append(f'{caption}：{notice}')
        self._nov_history_file_notice.setText('\n'.join(notices))
        self._nov_history_file_notice.setVisible(visible and bool(notices))

    def _regenerate_history_report(self, key):
        from vstacklens.desktop.report_regeneration import report_regeneration

        run_id = getattr(self._history_comparison, key, None)
        selected = self.baseline_run_combo if key == 'baseline_run_id' else self.comparison_run_combo
        if run_id and selected.currentData() == run_id and not self._history_report_formats(run_id):
            report_regeneration(self).start(run_id)

    def _nov_history_asset_page(self,delta):
        values=self._nov_history_view.get('asset_rows',[]);pages=max(1,(len(values)+49)//50)
        self._nov_asset_page_index=min(max(0,self._nov_asset_page_index+delta),pages-1);start=self._nov_asset_page_index*50
        table=self.history_asset_list;table.setRowCount(0)
        for entry in values[start:start+50]:row(table,[entry['change'],object_name(entry['kind']),entry['name'],entry['detail']],entry['identity'])
        table.horizontalHeader().setSectionResizeMode(3,QHeaderView.Stretch)
        self.history_asset_page_label.setText(f'显示 {min(start+50,len(values))} / {len(values)}')
        self.history_asset_prev.setEnabled(self._nov_asset_page_index>0);self.history_asset_next.setEnabled(self._nov_asset_page_index+1<pages)

    def _nov_history_trends(self, view):
        from PySide6.QtWidgets import QSizePolicy
        from vstacklens.desktop.ui_components import TrendCard

        clear(self._nov_trend_grid)
        self._nov_trend_grid.setAlignment(Qt.AlignTop)
        items = []
        source = view.get("trend_cards", [])
        memory = next((card for card in source if card.get("kind") == "memory"), None)
        if memory:
            items.append(TrendCard(memory))
        warnings = Card("接下来要注意")
        warnings.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        warnings.box.setAlignment(Qt.AlignTop)
        for entry in view.get("trend_attention", []):
            line = QHBoxLayout()
            description = label(entry["description"])
            description.setWordWrap(True)
            description.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            line.addWidget(description, 1)
            line.addWidget(label(entry["value"], bold=True))
            warnings.box.addLayout(line)
        if not view.get("trend_attention"):
            evaluated = any(entry.get("forecast") is not None for entry in view.get("forecasts", []))
            warnings.box.addWidget(label(
                "近两年没有需要注意的容量变化" if evaluated else "历史数据不足，暂不能判断"
            ))
        items.append(warnings)
        trends = view.get("trends", [])

        def numeric_card(title, key, unit):
            points = [{"timestamp": point["timestamp"], "value": point.get(key)} for point in trends]
            known = [point for point in points if point["value"] is not None]
            first = known[0] if known else {}
            data = {
                "title": title, "points": points, "unit": unit,
                "value": known[-1]["value"] if known else None,
                "first_caption": f"{str(first.get('timestamp', ''))[5:10]} 为 {first.get('value', '—')}",
            }
            return TrendCard(data)

        if trends:
            value = trends[-1].get("problem_count")
            items.append(TrendCard({"title": "问题数量", "points": trends, "value": value}, stacked=True))
            items.append(numeric_card("存在快照的虚拟机", "snapshot_vm_count", " 台"))
        storage = next((card for card in source if card.get("kind") == "storage"), None)
        if storage:
            items.append(TrendCard(storage))
        if trends:
            items.append(numeric_card("虚拟机数量", "vm_count", " 台"))
        for index, card in enumerate(items):
            self._nov_trend_grid.addWidget(card, index // 2, index % 2, Qt.AlignTop)
        self._nov_trend_grid.setColumnStretch(0, 1)
        self._nov_trend_grid.setColumnStretch(1, 1)

    def _nov_history_export_start(self):
        if getattr(self, "_history_export_worker", None) is not None:
            return
        config = self.service.load_config()
        worker = ComparisonExportWorker(
            self._db_path(), self._environment_id, self.baseline_run_combo.currentData(),
            self.comparison_run_combo.currentData(), config.report_output_dir, self,
            group_key=getattr(self, "_environment_group_key", None),
        )
        self._history_export_worker = worker
        self._nov_history_export.setEnabled(False)
        worker.completed.connect(self._nov_history_export_completed)
        worker.failed.connect(self._nov_history_export_failed)
        worker.finished.connect(self._nov_history_export_finished)
        worker.start()

    def _nov_history_export_completed(self,result):
        self._nov_last_export=result
        self._refresh_all_data()
        if not getattr(self,'_batch_closing',False):self._open_path_safe(result['html'])

    def _nov_history_export_failed(self,message):
        self._nov_history_message.setText(message);self._nov_history_message.show()

    def _nov_history_export_finished(self):
        worker=self._history_export_worker;self._history_export_worker=None
        if worker:worker.deleteLater()
        self._nov_history_export.setEnabled(bool(self._nov_history_view.get('category')))


# Capability gaps to retain in acceptance notes:
# * Existing HistoryComparison DTO has no host reboot/config-change rows; the
#   worker projection above supplies them only when saved fields are present.
# * Existing CLI export is HTML+comparison JSON, not Word/PDF or trend export.
# * Additive report-center registration/sidecar handling still needs parent wiring.
# * Current export renderer is not cooperatively cancellable. Exit should wait
#   using existing worker cleanup; do not advertise a cancel button or terminate.
# * Legacy category comparisons remain unavailable; underlying numeric zeros are
#   never used to imply no problems. Known raw inventory changes remain readable.
