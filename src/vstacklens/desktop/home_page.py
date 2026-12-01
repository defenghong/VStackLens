"""Environment overview. All business values arrive in one application payload."""
from __future__ import annotations
from PySide6.QtCore import Qt,Signal
from PySide6.QtGui import QFontMetrics, QFont
from PySide6.QtWidgets import (QWidget,QScrollArea,QVBoxLayout,QHBoxLayout,QBoxLayout,QGridLayout,
    QLabel,QTableWidget,QTableWidgetItem,QHeaderView,QSizePolicy,QFrame)
from vstacklens.desktop.ui_components import Card,KpiGrid,Meter,UsageCell,UsageBar,TrendPlot,CategoryTag,label,action
from vstacklens.application.home_view import memory_bytes
from vstacklens.desktop.widgets import risk_badge,status_badge
from vstacklens.desktop.presentation import local_time,ui_text


def text(value,unit=''):
    return '资料不足' if value is None else str(value)+unit


def capacity(value,*,bytes_value=False):
    if value is None:return '资料不足'
    gb=value/1024**3 if bytes_value else value
    return f'{gb/1024:.1f} TB' if gb>=1024 else f'{gb:.0f} GB'


def datastore_type_label(value):
    raw = str(value or "").strip()
    names = {"vmfs": "VMFS", "nfs": "NFS", "nfs41": "NFS", "vsan": "vSAN", "vvol": "vVol", "vvols": "vVol"}
    return names.get(raw.casefold(), raw)


def clear(box):
    while box.count():
        item=box.takeAt(0)
        if item.widget():item.widget().hide();item.widget().deleteLater()
        elif item.layout():clear(item.layout());item.layout().deleteLater()


class LinkedText(QLabel):
    activated=Signal()
    def __init__(self,value,bold=False):
        super().__init__(str(value));self.setWordWrap(True);self.setCursor(Qt.PointingHandCursor);self.setFocusPolicy(Qt.StrongFocus)
        font=QFont(self.font());font.setBold(bold);self.setFont(font)
    def mouseReleaseEvent(self,event):
        if event.button()==Qt.LeftButton:self.activated.emit()
        super().mouseReleaseEvent(event)
    def keyPressEvent(self,event):
        if event.key() in (Qt.Key_Return,Qt.Key_Enter,Qt.Key_Space):self.activated.emit()
        else:super().keyPressEvent(event)


def table_for(window,headers):
    table=QTableWidget(0,len(headers));table.setHorizontalHeaderLabels(headers);window._prepare_table(table)
    table.setWordWrap(False);table.setTextElideMode(Qt.ElideRight);table.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents);table.horizontalHeader().setStretchLastSection(True)
    return table


def row(table,values,key=None,group=False):
    index=table.rowCount();table.insertRow(index)
    for col,value in enumerate(values):
        item=QTableWidgetItem(ui_text('—' if value is None else str(value)));item.setToolTip(item.text());item.setData(Qt.UserRole,key)
        if group:item.setData(Qt.UserRole+1,'group');item.setFlags(Qt.NoItemFlags)
        table.setItem(index,col,item)
    if group:table.setSpan(index,0,1,table.columnCount())
    table.setRowHeight(index,26 if group else 38)
    return index


def size_host_columns(table):
    header = table.horizontalHeader()
    table.setProperty("measureCellWidgets", True)
    header.setStretchLastSection(False)
    header.setSectionResizeMode(QHeaderView.ResizeToContents)
    header.setSectionResizeMode(0, QHeaderView.Stretch)
    header.setSectionResizeMode(10, QHeaderView.Stretch)


def table_height(table):
    table.setFixedHeight(table.horizontalHeader().height()+sum(table.rowHeight(i) for i in range(table.rowCount()))+2)


class HomePage(QScrollArea):
    def __init__(self, window):
        super().__init__()
        self.window = window
        self.model = {}
        self.band = "wide"
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.body = QWidget()
        self.body.setObjectName("plainSurface")
        self.box = QVBoxLayout(self.body)
        self.box.setContentsMargins(24, 18, 24, 24)
        self.box.setSpacing(14)
        self.box.setAlignment(Qt.AlignTop)
        self.setWidget(self.body)
        self.empty = Card()
        self.empty.box.setContentsMargins(18, 70, 18, 70)
        self.empty_title = label("还没有巡检记录", "detail")
        self.empty_title.setAlignment(Qt.AlignCenter)
        self.empty.box.addWidget(self.empty_title)
        empty_actions = QHBoxLayout()
        empty_actions.addStretch()
        empty_actions.addWidget(action("开始第一次巡检", lambda: window.go_to_module('inspection_center'), primary=True))
        self.register = action("登记环境", lambda: window._edit_environment(None))
        empty_actions.addWidget(self.register)
        empty_actions.addStretch()
        self.empty.box.addLayout(empty_actions)
        self.box.addWidget(self.empty)
        self.empty.hide()
        self.identity = QWidget()
        self.identity.setObjectName("plainSurface")
        self.identity_box = QBoxLayout(QBoxLayout.LeftToRight, self.identity)
        self.identity_box.setContentsMargins(0, 0, 0, 0)
        self.identity_box.setSpacing(16)
        identity_left = QWidget()
        identity_left.setObjectName("plainSurface")
        left = QVBoxLayout(identity_left)
        left.setContentsMargins(0, 0, 0, 0)
        left.setSpacing(18)
        self.name = label("环境概览")
        self.name.setObjectName("homeEnvironmentTitle")
        self.name.setWordWrap(False)
        title_row = QHBoxLayout()
        title_row.addWidget(self.name)
        left.addLayout(title_row)
        self.facts = label("")
        self.facts.setWordWrap(True)
        left.addWidget(self.facts, 1)
        self.identity_box.addWidget(identity_left, 1)
        self.identity_right = QWidget()
        self.identity_right.setObjectName("plainSurface")
        right = QHBoxLayout(self.identity_right)
        right.setContentsMargins(0, 0, 0, 0)
        right.setSpacing(14)
        self.when = label("", "muted")
        right.addWidget(self.when)
        self.verdict = action("", self._risk)
        self.verdict.setObjectName("v5HealthSummary")
        title_row.addWidget(self.verdict)
        title_row.addStretch(1)
        self.failure = action("", lambda: window.go_to_module("report_center"), quiet=True)
        self.failure.setProperty("foreground", "P1")
        right.addWidget(self.failure)
        self.failure.hide()
        self.identity_box.addWidget(self.identity_right)
        self.box.addWidget(self.identity)
        self.loading = label("正在加载")
        self.box.addWidget(self.loading)
        self.kpis = KpiGrid([
            ("HostSystem", "ESXi 主机"), ("VirtualMachine", "虚拟机"),
            ("memory", "内存"), ("Datastore", "存储"),
        ])
        self.kpis.clicked.connect(self._asset)
        from vstacklens.desktop.inspection_v5 import pill
        self.kpi_tags = {}
        self.kpi_bars = {}
        for key, cell in self.kpis.cells.items():
            cell.box.removeWidget(cell.heading)
            heading = QHBoxLayout()
            heading.setContentsMargins(0, 0, 0, 0)
            heading.addWidget(cell.heading, 1)
            chip = pill("")
            heading.addWidget(chip)
            chip.hide()
            cell.box.insertLayout(0, heading)
            self.kpi_tags[key] = chip
            if key in ("memory","Datastore"):
                bar = UsageBar(None)
                bar.fill_role = "primary"
                cell.box.insertWidget(2, bar)
                self.kpi_bars[key] = bar
        self.kpis.setObjectName("plainSurface")
        self.kpis.grid.setSpacing(12)
        top = QWidget()
        top.setObjectName("plainSurface")
        self.top_box = QBoxLayout(QBoxLayout.LeftToRight, top)
        self.top_box.setContentsMargins(0,0,0,0)
        self.top_box.setSpacing(14)
        self.conclusion = Card()
        verdict_line = QHBoxLayout()
        verdict_line.setSpacing(16)
        self.conclusion_ring = QFrame()
        self.conclusion_ring.setFixedSize(84, 84)
        self.conclusion_ring.setObjectName("verdictCircle")
        ring = QVBoxLayout(self.conclusion_ring)
        ring.setContentsMargins(6, 0, 6, 0)
        ring.setSpacing(2)
        ring.setAlignment(Qt.AlignCenter)
        self.conclusion_health = label("", "inline")
        self.conclusion_health.setAlignment(Qt.AlignCenter)
        self.conclusion_caption = label("健康结论", "muted")
        self.conclusion_caption.setAlignment(Qt.AlignCenter)
        ring.addWidget(self.conclusion_health)
        ring.addWidget(self.conclusion_caption)
        verdict_line.addWidget(self.conclusion_ring)
        messages = QVBoxLayout()
        self.conclusion_headline = label("", "card")
        self.conclusion_headline.setWordWrap(True)
        self.conclusion_advice = label("")
        self.conclusion_advice.setWordWrap(True)
        messages.addWidget(self.conclusion_headline)
        messages.addWidget(self.conclusion_advice)
        levels = QHBoxLayout()
        from vstacklens.desktop.inspection_v5 import pill
        self.conclusion_levels = {}
        for name in ("P1","P2","P3"):
            chip = pill("")
            levels.addWidget(chip)
            self.conclusion_levels[name] = chip
        levels.addStretch()
        messages.addLayout(levels)
        verdict_line.addLayout(messages, 1)
        self.conclusion.box.addLayout(verdict_line)
        self.top_box.addWidget(self.conclusion, 5)
        self.top_box.addWidget(self.kpis, 7)
        self.top_row = top
        self.box.addWidget(top)
        self.sections = QWidget()
        self.sections.setObjectName("plainSurface")
        self.sections_box = QVBoxLayout(self.sections)
        self.sections_box.setContentsMargins(0, 0, 0, 0)
        self.sections_box.setSpacing(12)
        self.box.addWidget(self.sections)
        self.cluster_blocks = []
        self.meters = []
        self.set_loading()

    def set_loading(self, environment_name="环境概览"):
        self.model = {}
        self.name.setText(environment_name)
        self.facts.clear()
        self.identity.show()
        self.identity_right.hide()
        self.empty.hide()
        self.top_row.hide()
        self.sections.hide()
        self.loading.setText("正在加载")
        self.loading.show()

    def show_error(self, message):
        self.loading.setText(message)
        self.loading.show()

    def _asset(self, kind, name=None, key=None):
        self.window._browse_run_id = None
        self.window._browse_scope = None
        self.window._modern_asset_route(kind, name, key)

    def _risk(self, item=None):
        self.window._browse_run_id = None
        self.window._browse_scope = None
        self.window.go_to_module("risk_center")
        if isinstance(item, dict):
            self.window.risk_keyword_input.setText(item.get("title") or "")
            listing = self.window.risk_list
            if listing.rowCount():
                listing.setCurrentCell(0, 1)

    def _report(self):
        formats=getattr(self.window,'_desktop_report_formats',{}).get(self.model.get('run_id'),{})
        path=next((formats[k] for k in ('PDF','Word','HTML') if k in formats),None)
        if path:self.window._open_path_safe(path)
        else:self.window.go_to_module('report_center')

    def set_model(self, model):
        # One GUI operation publishes the model and its complete geometry.
        # No timer delays real data, and a cache hit cannot paint half a frame.
        explicitly_disabled = self.testAttribute(Qt.WA_ForceUpdatesDisabled)
        self.setUpdatesEnabled(False)
        try:
            self._apply_model(model)
            # Qt queues the first show of widgets inserted into a visible
            # layout. Show the new section roots now, before computing sizes.
            if self.model.get('has_data'):
                for index in range(self.sections_box.count()):
                    section = self.sections_box.itemAt(index).widget()
                    if section is not None:
                        section.show()
            for area in (self.widget(), self.kpis, *self.kpis.cells.values(), self.sections):
                area.ensurePolished()
                if area.layout():
                    area.layout().activate()
            self.widget().updateGeometry()
            desired = self.box.totalHeightForWidth(self.viewport().width())
            if desired < 0:
                desired = self.box.sizeHint().height()
            self.body.resize(self.viewport().width(), max(self.viewport().height(), desired))
            self.widget().layout().activate()
        finally:
            self.setUpdatesEnabled(not explicitly_disabled)

    def _apply_model(self, model):
        self.model = model or {}
        model = self.model
        self.loading.hide()
        if not model.get("has_data"):
            prefix = model.get("environment_name", "")
            self.empty_title.setText((prefix + " " if prefix else "") + "还没有巡检记录")
            self.register.setVisible(not model.get("environment_id"))
            self.empty.show()
            self.identity.hide()
            self.top_row.hide()
            self.kpis.hide()
            self.sections.hide()
            return
        self.empty.hide()
        self.identity.show()
        self.identity_right.show()
        self.top_row.show()
        self.kpis.show()
        self.sections.show()
        self.name.setText(" · ".join(filter(None, (model.get("environment_name", ""), "环境态势"))))
        facts = model.get("facts") or {}
        env = next((e for e in getattr(self.window, "_environment_archives", ()) if e.environment_id == model.get("environment_id")), None)
        parts = [env.address] if env else []
        if facts.get("version"):
            build = f"（{facts['build']}）" if facts.get("build") else ""
            parts.append("vCenter " + str(facts["version"]) + build)
        if facts.get("datacenters"):
            parts.append("数据中心 " + facts["datacenters"])
        parts.extend(model.get("product_facts", []))
        self.facts.setText(" · ".join(parts))
        self.when.setText("最近巡检 " + local_time(model["timestamp"]) if model.get("timestamp") else "")
        caliber = model.get("caliber") or {}
        health = ui_text(model.get("health_label") or "资料不足")
        early = caliber.get("state") == "legacy" or health == "早期巡检"
        count = caliber.get("problem_count")
        caption = "待复检" if early else health
        self.verdict.setText(caption + ("　" + str(count) + " 类问题" if count is not None and not early else ""))
        roles = {"危险": "P1", "关注": "P2", "需要关注": "P2", "存在整改事项": "P3", "健康": "success"}
        self.verdict.setProperty("pill", roles.get(health, "neutral"))
        self.verdict.style().unpolish(self.verdict)
        self.verdict.style().polish(self.verdict)
        latest = model.get("latest") or {}
        self.failure.setVisible(latest.get("run_status") == "failed")
        self.failure.setText(local_time(latest.get("ts", ""))[5:] + " 巡检失败")
        role = roles.get(health, "neutral")
        self.conclusion_ring.setProperty("tone", role)
        self.conclusion_health.setProperty("foreground", role)
        compact_health = {"需要关注": "关注", "存在整改事项": "整改", "高风险": "危险"}.get(health, health)
        if early:
            ring_text, ring_caption = "—", "待复检"
        elif health in {"资料不足", "评估受限"}:
            ring_text, ring_caption = "—", health
        else:
            ring_text = compact_health if len(compact_health) <= 2 else "—"
            ring_caption = "健康结论"
        self.conclusion_health.setText(ring_text)
        self.conclusion_caption.setText(ring_caption)
        for control in (self.conclusion_ring, self.conclusion_health):
            control.style().unpolish(control)
            control.style().polish(control)
        affected = caliber.get("affected_total")
        totals = []
        if count is not None:
            totals.append(f"{count} 类问题")
        if affected is not None:
            totals.append(f"{affected} 个涉及对象")
        if early:
            self.conclusion_headline.setText("上次巡检在口径更新前，需重新巡检后给出结论")
            advice = " · ".join(totals)
        else:
            self.conclusion_headline.setText(" · ".join([health, *totals]))
            attention = model.get("attention") or []
            advice = next((item.get("detail") for item in attention if item.get("detail") and item.get("kind") in ("P1", "P2", "P3")), "")
        self.conclusion_advice.setText(advice)
        self.conclusion_advice.setVisible(bool(advice))
        from vstacklens.desktop.inspection_v5 import change_pill
        counts = caliber.get("counts") or {}
        for name, title in zip(("P1","P2","P3"), ("严重","重要","优化")):
            value = counts.get(name)
            control = self.conclusion_levels[name]
            control.setVisible(value is not None)
            change_pill(control, f"{name} {title} {value}", name if value else "neutral")
        self._fill_v5_kpis(model)
        clear(self.sections_box)
        self.cluster_blocks = []
        self.meters = []
        self._resource_attention()
        self._hosts()
        self._storage_certificate()
        self._vms()
        self._problems()
        self._trends()
        self.apply_band(self.band)

    def _fill_v5_kpis(self, model):
        items = {item["key"]:item for item in model.get("kpis", [])}
        for key, cell in self.kpis.cells.items():
            item = items.get(key, {})
            cell.set_value(item.get("value"), item.get("unit", ""), item.get("note", ""), item.get("role", "text"))
            if item.get("value") is None:
                cell.value.setText("—")
        stores = [r for r in model.get("stores", ()) if
                  str((r.get("properties") or {}).get("datastore_type") or "").lower() == "vsan"]
        is_vsan = bool(stores or any(c.get("vsan_enabled") for c in model.get("clusters", ())))
        from vstacklens.desktop.inspection_v5 import change_pill
        hosts = [r.get("properties") or {} for r in model.get("hosts", ())]
        known_states = [h.get("connection_state") for h in hosts]
        disconnected = sum(state in ("disconnected", "notResponding") for state in known_states)
        host_badge = self.kpi_tags["HostSystem"]
        host_badge.setVisible(bool(disconnected or known_states and all(s == "connected" for s in known_states)))
        change_pill(host_badge, f"{disconnected} 台断开" if disconnected else "全部连接", "P2" if disconnected else "success")
        vm = model.get("vm_stats") or {}
        running = vm.get("running")
        vm_badge = self.kpi_tags["VirtualMachine"]
        vm_badge.setVisible(running is not None)
        change_pill(vm_badge, f"{running} 开机", "success" if running else "neutral")
        memory_usage = (items.get("memory") or {}).get("value")
        store_usage = (items.get("Datastore") or {}).get("value")
        for key, value in (("memory",memory_usage),("Datastore",None if is_vsan else store_usage)):
            bar = self.kpi_bars[key]
            numeric = isinstance(value, (int,float))
            bar.setVisible(numeric)
            if numeric:
                bar.set_value(value)
        storage = self.kpis.cells["Datastore"]
        self.kpi_tags["Datastore"].hide()
        storage.heading.setText("vSAN" if is_vsan else "存储")
        if is_vsan:
            props = (stores[0].get("properties") or {}) if len(stores) == 1 else {}
            known = props.get("vsan_object_count")
            facts = []
            if props.get("vsan_architecture"):
                facts.append(props["vsan_architecture"])
            disks = props.get("vsan_disk_group_count")
            if disks is not None:
                facts.append(f"{disks} 磁盘组")
            sync = props.get("vsan_resync_object_count")
            if sync is not None:
                facts.append(f"{sync} 个重同步" if sync else "无重同步")
            storage.set_value(known, " 个对象" if known is not None else "", " · ".join(facts), "text")
            if facts:
                storage.note.setText(" · ".join(facts))
            health = props.get("vsan_health_issue_count")
            if health is not None:
                chip = self.kpi_tags["Datastore"]
                chip.show()
                change_pill(chip, "健康" if health == 0 else "需要关注", "success" if health == 0 else "P2")
            if known is None:
                storage.value.setText("—")

    def _resource_attention(self):
        self.resource_row = QWidget()
        self.resource_row.setObjectName("plainSurface")
        self.resource_box = QBoxLayout(QBoxLayout.LeftToRight, self.resource_row)
        self.resource_box.setContentsMargins(0, 0, 0, 0)
        self.resource_box.setSpacing(12)
        card = Card("集群资源")
        card.header.addWidget(action("资产明细 →", lambda: self._asset("ClusterComputeResource")))
        self.cluster_grid = QGridLayout()
        self.cluster_grid.setContentsMargins(0, 0, 0, 0)
        self.cluster_grid.setSpacing(14)
        self.cluster_grid.setAlignment(Qt.AlignTop)
        card.box.addLayout(self.cluster_grid, 1)
        for cluster in self.model.get("clusters", [])[:4]:
            block = QFrame()
            block.setObjectName("subtleCard")
            box = QVBoxLayout(block)
            box.setContentsMargins(13, 11, 13, 11)
            box.setSpacing(6)
            header = QHBoxLayout()
            header.setSpacing(6)
            header.addWidget(label(cluster["name"], "cluster"))
            if cluster.get("vsan_enabled"):
                header.addWidget(CategoryTag("vSAN", fit=True))
            for key, title in (("ha_enabled", "HA"), ("drs_enabled", "DRS")):
                flag = cluster["properties"].get(key)
                caption = title if flag is True else title + (" 未启用" if flag is False else " 资料不足")
                from vstacklens.desktop.inspection_v5 import pill
                header.addWidget(pill(caption, "success" if flag is True else "neutral"))
            header.addStretch()
            box.addLayout(header)
            meta = label(cluster.get("meta", ""), "muted")
            meta.setWordWrap(True)
            box.addWidget(meta)
            metrics = QVBoxLayout()
            metrics.setSpacing(8)
            memory = cluster["memory"]
            data = [
                ("CPU", cluster.get("cpu_percent"), cluster.get("cpu_detail", ""), 80),
                ("内存", memory["percent"], cluster.get("memory_detail", ""), 70),
            ]
            for title, value, detail, threshold in data:
                meter = Meter(title, value, detail, threshold=threshold)
                meter.bar.fill_role = cluster.get({'CPU':'cpu_role','内存':'memory_role','存储':'storage_role'}[title], 'text')
                metrics.addWidget(meter)
                self.meters.append(meter)
            box.addLayout(metrics)
            failure = memory.get("failure_percent")
            if failure is not None:
                tone = "success" if failure < 100 else "P2"
                hint = label(f"N+1  ·  {failure:.0f}%  ·  " + cluster.get("failure_note", "—"))
                hint.setWordWrap(True)
                hint.setProperty("pill", tone)
                box.addWidget(hint)
            elif memory.get("host_count") == 1:
                box.addWidget(label("只有 1 台主机", "muted"))
            block.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
            self.cluster_blocks.append(block)
        if not self.cluster_blocks:
            card.box.addWidget(label("资料不足", "muted"))
        if self.model.get("extra_clusters"):
            card.box.addWidget(action(
                f"另外 {self.model['extra_clusters']} 个集群", lambda: self._asset("ClusterComputeResource"), quiet=True,
            ))
        self.resource_card = card
        self.resource_box.addWidget(card, 155)
        self.attention_card = self.attention_card_for(self.model)
        self.resource_box.addWidget(self.attention_card, 100)
        self.sections_box.addWidget(self.resource_row)

    def attention_card_for(self, model, title="需要关注", *, objects_on_right=False):
        card = Card(title)
        card.header.addWidget(action("风险中心 →", self._risk))
        entries = (model.get("attention") or [])
        entries = ([x for x in entries if x.get("kind") in ("P1","P2","P3")] +
                   [x for x in entries if x.get("kind") not in ("P1","P2","P3")])[:5]
        if not entries:
            label_text = "资料不足" if (model.get("caliber") or {}).get("problem_count") is None else "没有需要注意的事项"
            card.box.addWidget(label(label_text))
            return card

        def open_entry(item):
            if item["kind"] in {"P1", "P2", "P3"}:
                self._risk(item)
            else:
                self._asset(item.get("asset_type", "HostSystem"), item.get("target"), item.get("target_key"))

        if objects_on_right:
            from vstacklens.desktop.widgets import ElidingLabel

            font = QFont(self.font())
            font.setBold(True)
            metrics = QFontMetrics(font)
            title_width = min(320, max(metrics.horizontalAdvance(item["title"]) for item in entries) + 8)
        for index, item in enumerate(entries):
            if index:
                divider = QFrame()
                divider.setObjectName("rowDivider")
                divider.setFixedHeight(1)
                card.box.addWidget(divider)
            body = QWidget()
            body.setObjectName("plainSurface")
            grid = QGridLayout(body)
            grid.setContentsMargins(0, 0, 0, 0)
            grid.setHorizontalSpacing(10)
            grid.setVerticalSpacing(2)
            kind = item["kind"]
            tag = risk_badge(kind) if kind in {"P1", "P2", "P3"} else CategoryTag(kind)
            tag.setFixedWidth(62)
            grid.addWidget(tag, 0, 0, Qt.AlignTop)
            title = LinkedText(item["title"], True)
            title.activated.connect(lambda entry=item: open_entry(entry))
            grid.addWidget(title, 0, 1)
            if objects_on_right:
                detail = ElidingLabel(item.get("detail", ""), plain_text=True)
                detail.setObjectName("mutedText")
                grid.setColumnMinimumWidth(1, title_width)
                grid.addWidget(detail, 0, 2)
                grid.setColumnStretch(2, 1)
            else:
                detail = label(item.get("detail", ""), "muted")
                detail.setWordWrap(True)
                grid.addWidget(detail, 1, 1)
                grid.setColumnStretch(1, 1)
            card.box.addWidget(body)
        card.box.addStretch(1)
        line = QFrame()
        line.setObjectName("rowDivider")
        line.setFixedHeight(1)
        card.box.addWidget(line)
        foot = QHBoxLayout()
        comparison = model.get("comparison")
        if comparison:
            foot.addWidget(label(comparison.get("summary", ""), "muted"))
        foot.addStretch()
        count = model.get("caliber", {}).get("problem_count")
        caption = f"全部 {count} 类问题" if count is not None else "风险中心"
        foot.addWidget(action(caption, self._risk, quiet=True))
        card.box.addLayout(foot)
        return card

    def _hosts(self):
        card = Card("ESXi 主机")
        card.add_action("资产中心", lambda: self._asset("HostSystem"))
        hosts = self.model.get("hosts", [])
        if hosts:
            from vstacklens.desktop.inspection_v5 import pill
            card.header.insertWidget(1, pill(f"{len(hosts)} 台"))
        table = table_for(self.window, ["主机", "集群", "ESXi", "CPU", "内存", "vCPU : pCPU", "需要关注"])
        self.host_table = table
        from vstacklens.desktop.november_lists import host_allocation
        from vstacklens.application.home_view import category_level
        from vstacklens.desktop.inspection_v5 import inline_cell, pill
        from vstacklens.desktop.widgets import ElidingLabel

        categories = (self.model.get("caliber") or {}).get("categories") or []
        for host in hosts:
            props = host["properties"]
            ratio = host_allocation(props)
            level = host.get("status_level")
            status = host.get("status") if level not in ("ok", None, "none") else None
            idx = row(table, [host["object_name"], host.get("cluster"), props.get("esxi_version"),
                              None, None, ratio, status], host)
            for col, key in ((3, "cpu_usage_avg"), (4, "memory_usage_avg")):
                usage = UsageCell(props.get(key))
                usage.findChild(UsageBar).fill_role = "primary"
                table.setCellWidget(idx, col, usage)
            concerns = {}
            for category in categories:
                priority = category_level([category], host)
                title = category.get("title") or category.get("name")
                if priority in ("P1", "P2", "P3") and title:
                    concerns.setdefault(ui_text(title), priority)
            if status:
                concerns.setdefault(ui_text(status), level if level in ("P1", "P2", "P3") else "neutral")
            if concerns:
                chips = []
                full = " · ".join(concerns)
                table.item(idx, 6).setText(full)
                table.item(idx, 6).setToolTip(full)
                for title, priority in list(concerns.items())[:2]:
                    chip = ElidingLabel(title, plain_text=True)
                    chip.setObjectName("hostConcern")
                    chip.setProperty("pill", priority)
                    chip.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
                    chip.setMinimumHeight(20)
                    chip.setMaximumWidth(min(124, chip.fontMetrics().horizontalAdvance(title) + 18))
                    chips.append(chip)
                if len(concerns) > len(chips):
                    overflow = pill(f"+{len(concerns) - len(chips)}")
                    overflow.setToolTip(full)
                    chips.append(overflow)
                table.setCellWidget(idx, 6, inline_cell(*chips))
        def open_host(index, _column):
            host = table.item(index, 0).data(Qt.UserRole)
            if host:
                self._asset("HostSystem", host["object_name"], host["object_key"])

        table.cellDoubleClicked.connect(open_host)
        header = table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(QHeaderView.Stretch)
        table.setProperty("measureCellWidgets", True)
        header.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        self.host_table.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        table_height(table)
        card.box.addWidget(table)
        self.sections_box.addWidget(card)

    def _storage_certificate(self):
        self.storage_row = QWidget()
        self.storage_row.setObjectName("plainSurface")
        self.storage_box = QBoxLayout(QBoxLayout.LeftToRight, self.storage_row)
        self.storage_box.setContentsMargins(0, 0, 0, 0)
        self.storage_box.setSpacing(12)
        storage = Card("存储")
        storage.header.addWidget(label(self.model.get("storage_title", ""), "muted"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(7)
        for index, store in enumerate(self.model.get("stores", [])):
            props = store["properties"]
            name = label(store["object_name"])
            name.setToolTip(store["object_name"])
            name.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
            grid.addWidget(name, index, 0)
            grid.addWidget(label(datastore_type_label(props.get("datastore_type")), "muted"), index, 1)
            total = props.get("datastore_capacity_gb")
            grid.addWidget(label(capacity(total) if total is not None else ""), index, 2)
            percent = props.get("used_percent")
            bar = UsageBar(percent, threshold=75)
            bar.markers = (75, 90)
            role = store.get("role")
            bar.fill_role = role if role in ("P1", "P2", "P3") else ("P2" if percent is not None and percent >= bar.threshold else "primary")
            grid.addWidget(bar, index, 3)
            value = label(text(round(percent) if percent is not None else None, "%"))
            value.setAlignment(Qt.AlignRight)
            grid.addWidget(value, index, 4)
        grid.setColumnStretch(0, 13)
        grid.setColumnStretch(3, 16)
        storage.box.addLayout(grid)
        storage.box.addStretch()
        self.storage_box.addWidget(storage, 1)
        self.storage_box.addWidget(self._certificate_card(), 1)
        self.sections_box.addWidget(self.storage_row)

    def _certificate_card(self):
        card = Card("证书与授权")
        count = self.model.get("certificate_attention_count")
        status = "全部正常" if self.model.get("certificate_verdict") == "正常" else "资料不足"
        card.header.addWidget(label(f"{count} 项需关注" if count else status, "muted"))
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(7)
        for column, heading in enumerate(("项目", "到期日", "剩余")):
            grid.addWidget(label(heading, "muted"), 0, column)
        for index, cert in enumerate(self.model.get("certificate_rows", []), 1):
            name = label(cert.get("name", ""))
            name.setWordWrap(True)
            grid.addWidget(name, index, 0)
            expiry = cert.get("expiry_date") or "资料不足"
            days_text = cert.get("days_text") or "资料不足"
            grid.addWidget(label(expiry), index, 1)
            days = label("" if expiry == days_text == "资料不足" else days_text)
            days.setProperty("foreground", cert.get("role", "text"))
            grid.addWidget(days, index, 2)
        grid.setColumnStretch(0, 1)
        card.box.addLayout(grid)
        line = QFrame()
        line.setObjectName("rowDivider")
        line.setFixedHeight(1)
        card.box.addWidget(line)
        licenses = self.model.get("licenses", [])
        if licenses and all(entry.get("expiry_date") in (None, "", "资料不足") for entry in licenses):
            licenses = [{"name": "授权", "expiry_date": "资料不足"}]
        grid = QGridLayout()
        grid.setHorizontalSpacing(14)
        for index, entry in enumerate(licenses):
            name = label(entry.get("name") or "授权")
            name.setWordWrap(True)
            grid.addWidget(name, index, 0)
            grid.addWidget(label(entry.get("expiry_date") or "资料不足"), index, 1)
        grid.setColumnStretch(0, 1)
        card.box.addLayout(grid)
        card.box.addStretch()
        return card

    def _vms(self):
        card=Card('虚拟机');card.add_action('资产中心',lambda:self._asset('VirtualMachine'));stats=self.model.get('vm_stats',{});numbers=QHBoxLayout();numbers.setSpacing(28)
        for key,title in (('running','运行中'),('off','已关机'),('vcpu_running','运行中的 vCPU'),('snapshots','有快照'),('iso','挂载 ISO')):
            col=QVBoxLayout();col.setSpacing(2);v=label(text(stats.get(key)),'stat',True);v.setProperty('foreground','subtext' if stats.get(key)==0 else 'text');col.addWidget(v);col.addWidget(label(title,'muted'));numbers.addLayout(col,1)
        card.box.addLayout(numbers);line=QFrame();line.setObjectName('rowDivider');line.setFixedHeight(1);card.box.addWidget(line)
        self.vm_panels=QBoxLayout(QBoxLayout.LeftToRight);self.vm_panels.setSpacing(24);panels=self.model.get('vm_panels',{})
        for key,title in (('os','操作系统'),('disk','占用磁盘最多'),('snapshots','快照保留最久')):
            part=QWidget();part.setObjectName('plainSurface');vb=QVBoxLayout(part);vb.setContentsMargins(0,0,0,0);vb.setSpacing(7);vb.addWidget(label(title,'muted'));g=QGridLayout();g.setHorizontalSpacing(12)
            for r,entry in enumerate(panels.get(key,[])):
                name,value=entry[:2]
                n=label(name);n.setToolTip(name);n.setSizePolicy(QSizePolicy.Ignored,QSizePolicy.Preferred);g.addWidget(n,r,0)
                if key=='os':
                    bar=UsageBar(entry[2]);bar.fill_role='plot';bar.setMaximumWidth(120);g.addWidget(bar,r,1)
                v=label(capacity(value,bytes_value=True) if key=='disk' else f'{value:g} 天' if key=='snapshots' else str(value));v.setAlignment(Qt.AlignRight);g.addWidget(v,r,2 if key=='os' else 1)
            if key=='snapshots' and not panels.get(key):g.addWidget(label('没有快照' if self.model.get('vm_stats',{}).get('snapshots')==0 else '资料不足'),0,0)
            g.setColumnStretch(0,1);vb.addLayout(g);vb.addStretch();self.vm_panels.addWidget(part,1)
        card.box.addLayout(self.vm_panels);self.sections_box.addWidget(card)

    def _problems(self):
        card=Card('巡检问题',tight=True);card.add_action('风险中心',self._risk);card.add_action('打开报告',self._report);line=QHBoxLayout();line.setContentsMargins(16,2,16,4);line.setSpacing(22)
        line.addWidget(label(self.model.get('health_label','资料不足'),'stat',True));cal=self.model.get('caliber',{})
        for value,caption in [(cal.get('problem_count'),'类问题'),(cal.get('affected_total'),'个涉及对象')]+[(cal.get('counts',{}).get(k),k) for k in ('P1','P2','P3')]:
            pair = QVBoxLayout() if value is None else QHBoxLayout()
            pair.setSpacing(2 if value is None else 4)
            number = label("—" if value is None else str(value), 'inline', True)
            number.setProperty('foreground', 'subtext' if value in (None, 0) else 'text')
            pair.addWidget(number)
            pair.addWidget(label(f"{caption} · 资料不足", 'muted') if value is None else label(caption))
            line.addLayout(pair)
        line.addStretch();card.box.addLayout(line);comparison=self.model.get('comparison');headers=['等级','问题','涉及']+(['比上次'] if comparison else []);t=table_for(self.window,headers)
        for item in [*self.model.get('problem_rows', []), *self.model.get('product_problem_rows', [])]:
            values=[item.get('priority'),item['title'],text(item.get('count'),item.get('unit','个'))]+([item.get('change_text','')] if comparison else [])
            i=row(t,values,item);t.item(i,2).setTextAlignment(Qt.AlignRight|Qt.AlignVCenter)
            if item.get('priority') in {'P1','P2','P3'}:t.setCellWidget(i,0,risk_badge(item['priority']))
            if item.get('resolved'):
                for c in range(t.columnCount()):t.item(i,c).setData(Qt.UserRole+1,'resolved')
        t.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch);t.horizontalHeader().setStretchLastSection(False);t.setColumnWidth(0,58);t.cellDoubleClicked.connect(lambda r,c:self._risk(t.item(r,0).data(Qt.UserRole)));table_height(t);card.box.addWidget(t);self.problem_table=t;self.sections_box.addWidget(card)

    def _trends(self):
        from vstacklens.desktop.ui_components import TrendCard

        self.trend_grid = QGridLayout()
        self.trend_grid.setContentsMargins(0, 0, 0, 0)
        self.trend_grid.setSpacing(12)
        self.trend_widgets = [TrendCard(data) for data in self.model.get("trend_cards", [])]
        self.sections_box.addLayout(self.trend_grid)

    def apply_band(self, band):
        self.band = band
        self.kpis.set_band(band)
        self.top_box.setDirection(QBoxLayout.LeftToRight if band == "wide" else QBoxLayout.TopToBottom)
        narrow = band in {"narrow", "very_narrow", "tiny"}
        direction = QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight
        self.identity_box.setDirection(direction)
        self.identity_box.setAlignment(self.identity_right, Qt.AlignLeft if narrow else Qt.Alignment())
        if not hasattr(self, "resource_box"):
            return
        card_direction = QBoxLayout.TopToBottom if narrow else QBoxLayout.LeftToRight
        self.resource_box.setDirection(card_direction)
        self.resource_box.setStretch(0, 110 if band in {"narrow", "very_narrow"} else 155)
        self.resource_box.setStretch(1, 100)
        columns = 2 if band == "wide" else 1
        for column in range(2):
            self.cluster_grid.setColumnStretch(column, int(column < columns))
        for index, block in enumerate(self.cluster_blocks):
            self.cluster_grid.removeWidget(block)
            self.cluster_grid.addWidget(block, index // columns, index % columns)
        for meter in self.meters:
            meter.compact(columns == 1)
        self.storage_box.setDirection(card_direction)
        self.vm_panels.setDirection(card_direction)
        columns = 3 if band == "wide" else 1 if band == "tiny" else 2
        for column in range(3):
            self.trend_grid.setColumnStretch(column, int(column < columns))
        for index, card in enumerate(self.trend_widgets):
            self.trend_grid.removeWidget(card)
            self.trend_grid.addWidget(card, index // columns, index % columns)
