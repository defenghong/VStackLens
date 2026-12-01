"""Widgets and read-only presentation used by the v5 inspection workspace."""
from collections import Counter
from datetime import datetime
from pathlib import Path
import re

from PySide6.QtCore import Qt, Signal, QRectF
from PySide6.QtGui import QColor, QPainter, QPen
from PySide6.QtWidgets import QBoxLayout, QFrame, QHBoxLayout, QHeaderView, QLabel, QSizePolicy, QVBoxLayout, QWidget

from vstacklens.desktop.bestpractice_ui import BEST_PRACTICE, FAULT_INSPECTION
from vstacklens.desktop.home_page import row, table_for
from vstacklens.desktop.navigation_icons import navigation_icon
from vstacklens.desktop.presentation import local_time, ui_text
from vstacklens.desktop.standard_progress import elapsed_text
from vstacklens.desktop.theme import COLORS
from vstacklens.desktop.ui_components import Card, action, label

STANDARD = "标准巡检"
TYPES = (STANDARD, FAULT_INSPECTION, BEST_PRACTICE)
DESCRIPTIONS = (
    "全面检查 vCenter，可附带 NSX、AVI，出客户报告",
    "按 Broadcom 已知问题核对日志、事件和配置",
    "对照 VMware 官方最佳实践检查配置是否合规",
)
LEVELS = ("P1", "P2", "P3")
LEVEL_NAMES = {"P1": "严重", "P2": "重要", "P3": "优化"}
COUNT_TITLES = ("集群", "主机", "虚拟机", "数据存储", "端口组", "vSAN 磁盘组")
STAGE_NAMES = {
    "collecting_environment": "读取环境清单", "collecting_clusters": "读取集群配置",
    "building_cluster_objects": "整理集群", "collecting_hosts": "读取主机与网络",
    "building_host_objects": "整理主机", "collecting_storage_network": "读取存储与网络",
    "building_storage_objects": "整理数据存储", "collecting_vms": "读取虚拟机配置",
    "building_vm_objects": "整理虚拟机", "collecting_performance": "读取性能指标",
    "collecting_vsan": "读取 vSAN 集群", "collecting_vsan_disk_groups": "读取 vSAN 磁盘组",
    "collecting_portgroups": "读取端口组", "collecting_certificates": "读取证书",
    "collecting_alarms_permissions": "读取告警与权限", "collecting_permissions": "读取权限",
}
COUNT_STAGES = {
    "building_cluster_objects": "集群", "building_host_objects": "主机",
    "building_vm_objects": "虚拟机", "building_storage_objects": "数据存储",
    "collecting_portgroups": "端口组", "collecting_vsan_disk_groups": "vSAN 磁盘组",
}


def parse_stage(value):
    stage = str(value or "").rsplit(".", 1)[-1]
    head, _, count = stage.partition(":")
    parsed = re.fullmatch(r"(\d+)/(\d+)", count)
    return head, (int(parsed[1]), int(parsed[2])) if parsed else None


def pill(text, role="neutral"):
    result = label(text)
    result.setProperty("pill", role)
    result.setMinimumHeight(20)
    result.setSizePolicy(QSizePolicy.Maximum, QSizePolicy.Fixed)
    return result


def inline_cell(*controls, align=Qt.AlignLeft):
    """Keep table capsules and actions at their content width."""
    cell = QWidget()
    cell.setObjectName("plainSurface")
    layout = QHBoxLayout(cell)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(5)
    layout.setAlignment(align | Qt.AlignVCenter)
    for control in controls:
        layout.addWidget(control, alignment=Qt.AlignVCenter)
    return cell


def change_pill(control, text, role):
    if control.text() == text and control.property("pill") == role:
        return
    control.setText(text)
    control.setProperty("pill", role)
    control.style().unpolish(control)
    control.style().polish(control)


def affected_object_summary(category, *, names=False):
    objects = category.get("affected_objects") or []
    count = category.get("affected_object_count")
    if not isinstance(count, int) or count <= 0 or len(objects) != count:
        return ""
    titles = [obj.get("object_name") for obj in objects]
    if names and count <= 2 and all(titles):
        return "、".join(titles)
    from vstacklens.desktop.presentation import object_name

    units = {"HostSystem": "台主机", "VirtualMachine": "台虚拟机", "ClusterComputeResource": "个集群",
             "Datastore": "个数据存储", "vCenter": "个 vCenter"}
    kinds = Counter(obj.get("object_type") for obj in objects)
    return " / ".join(f"{total} {units.get(kind) or ('个' + object_name(kind))}"
                      for kind, total in kinds.items() if kind)


def duration(start, finish):
    try:
        seconds = (datetime.fromisoformat(finish) - datetime.fromisoformat(start)).total_seconds()
    except (ValueError, TypeError):
        return None
    return seconds if seconds >= 0 else None


def _level(value):
    return value if value in LEVELS else "neutral"


def recent_tasks(window):
    rows = []
    scoped = getattr(window, "_environment_id", None)
    for task in getattr(window, "_nov_history_rows", ()):
        stamp = getattr(task, "finished_at", None) or getattr(task, "updated_at", None)
        if not stamp:
            continue
        cal = getattr(task, "customer_caliber", None) or {}
        count = cal.get("problem_count")
        saved_health = (cal.get("health") or {}).get("label") or getattr(task, "health_status", None)
        health = "早期巡检" if cal.get("state") == "legacy" else ui_text(saved_health or "")
        state = getattr(task, "run_status", "")
        if getattr(task, "connection_failed", False):
            status, tone = "连接失败", "P1"
        elif state == "success":
            status = (" · ".join(filter(None, [health, f"{count} 类" if count is not None else ""])) or "完成")
            tone = "P1" if cal.get("counts", {}).get("P1") else "P2" if count else "neutral"
        else:
            status = {"failed": "失败", "cancelled": "已取消"}.get(state, "—")
            tone = "neutral"
        kind = STANDARD
        scope = getattr(task, "environment_display_name", None) or getattr(task, "vcenter", None) or "—"
        formats = getattr(window, "_desktop_report_formats", {}).get(task.run_id, {})
        rows.append(dict(stamp=stamp, kind=kind, scope=scope, status=status, tone=tone, count=count, ok=state=="success",
                         elapsed=duration(getattr(task, "started_at", None), getattr(task, "finished_at", None)),
                         formats=formats, run=task.run_id))
    members = getattr(getattr(window, "_active_environment_group", None), "member_ids", ())
    for metadata in getattr(window, "_report_metadata", {}).values():
        record = metadata.get("desktop_record") or {}
        kind = {"bestpractice": BEST_PRACTICE, "deep": FAULT_INSPECTION}.get(record.get("kind"))
        if not kind or (scoped and record.get("environment_id") not in (scoped, *members)):
            continue
        summary = record.get("summary") or {}
        count = summary.get("failed") if kind == BEST_PRACTICE else summary.get("review")
        status = record.get("status") or "—"
        if status in {"完成", "已完成"} or record.get("run_status") == "completed":
            if count is not None:
                status = f"{count} 项不符合" if kind == BEST_PRACTICE else f"{count} 项需复核"
        tone = "P1" if (summary.get("by_level") or {}).get("P1") else "P2" if count else "neutral"
        rows.append(dict(stamp=record.get("created_at") or "", kind=kind, count=count,
                         scope=record.get("environment_name") or "—", status=status,tone=tone,
                         elapsed=duration(record.get("started_at"), record.get("finished_at")),
                         formats=metadata.get("desktop_formats", {}),run=None,manifest=record.get("record_path")))
    return sorted(rows, key=lambda item: item["stamp"], reverse=True)


class TypeCard(Card):
    selected = Signal()
    previous_requested = Signal()

    def __init__(self, title, description, icon):
        super().__init__()
        self.setObjectName("typeCard")
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(title)
        from PySide6.QtWidgets import QGraphicsOpacityEffect
        self._inactive = QGraphicsOpacityEffect(self)
        self._inactive.setOpacity(0.50)
        self._inactive.setEnabled(False)
        self.setGraphicsEffect(self._inactive)
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        self.box.setContentsMargins(16, 13, 16, 12)
        self.box.setSpacing(7)
        line = QHBoxLayout()
        emblem = QLabel()
        emblem.setObjectName("typeIcon")
        emblem.setFixedSize(34, 34)
        emblem.setAlignment(Qt.AlignCenter)
        line.addWidget(emblem)
        texts = QVBoxLayout()
        texts.setSpacing(1)
        self.heading = label(title, "card")
        self.description = label(description, "muted")
        self.description.setWordWrap(True)
        texts.addWidget(self.heading)
        texts.addWidget(self.description)
        line.addLayout(texts, 1)
        self.box.addLayout(line)
        self.line = QFrame()
        self.line.setObjectName("rowDivider")
        self.line.setFixedHeight(1)
        self.box.addWidget(self.line)
        footer = QHBoxLayout()
        self.last = label("本环境尚未做过", "muted")
        footer.addWidget(self.last, 1)
        self.result = pill("—")
        self.result.installEventFilter(self)
        footer.addWidget(self.result)
        self.box.addLayout(footer)
        self.emblem, self.icon = emblem, icon
        self.refresh_icon()

    def eventFilter(self, watched, event):
        from PySide6.QtCore import QEvent
        if watched is self.result and event.type() == QEvent.MouseButtonRelease and event.button() == Qt.LeftButton:
            self.previous_requested.emit()
            return True
        return super().eventFilter(watched, event)

    def refresh_icon(self):
        self.emblem.setPixmap(navigation_icon(self.icon, size=20, color=COLORS["primary"]).pixmap(20, 20))

    def changeEvent(self, event):
        super().changeEvent(event)
        from PySide6.QtCore import QEvent
        if event.type() == QEvent.StyleChange and hasattr(self, "emblem"):
            self.refresh_icon()
        elif event.type() == QEvent.EnabledChange and hasattr(self, "_inactive"):
            self._inactive.setEnabled(not self.isEnabled())

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton and self.rect().contains(event.position().toPoint()):
            self.selected.emit()
        super().mouseReleaseEvent(event)

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Space, Qt.Key_Return, Qt.Key_Enter):
            self.selected.emit()
        else:
            super().keyPressEvent(event)


class ProblemBars(QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumHeight(145)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.setMouseTracking(True)
        self.points = []

    def set_points(self, points):
        self.points = points
        self.update()

    def mouseMoveEvent(self, event):
        if self.points and self.width():
            index = max(0, min(len(self.points)-1, int(event.position().x() * len(self.points) / self.width())))
            point = self.points[index]
            categories = point["risk_counts"]
            self.setToolTip(local_time(point["timestamp"])[5:10] + " · " +
                            " · ".join(f"{role} {categories.get(role, 0)}" for role in LEVELS))

    def paintEvent(self, event):
        if not self.points:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        cells = self.width()/len(self.points)
        floor = self.height()-23
        maximum = max(1, *(point["problem_count"] for point in self.points))
        for index, point in enumerate(self.points):
            center = (index+.5)*cells
            y = floor
            for role in LEVELS:
                count = point["risk_counts"].get(role, 0)
                if not count:
                    continue
                height = count / maximum * max(1, floor-26)
                painter.setBrush(QColor(COLORS[role]))
                painter.setPen(Qt.NoPen)
                painter.drawRoundedRect(QRectF(center-13, y-height, 26, max(1, height-2)), 3, 3)
                y -= height
            font = painter.font()
            font.setBold(index == len(self.points)-1)
            painter.setFont(font)
            painter.setPen(QColor(COLORS["text"]))
            painter.drawText(QRectF(center-cells/2, y-20, cells, 19), Qt.AlignCenter, str(point["problem_count"]))
            painter.drawText(QRectF(center-cells/2, floor+3, cells, 19), Qt.AlignCenter,
                             local_time(point["timestamp"])[5:10])


class RecentInspection(QWidget):
    def __init__(self, window):
        super().__init__(window)
        self.hide()
        self.window = window
        self.columns = QBoxLayout(QBoxLayout.LeftToRight, self)
        self.columns.setContentsMargins(0, 0, 0, 0)
        self.columns.setSpacing(14)
        recent = Card("最近巡检")
        recent.header.addWidget(action("全部任务记录 →", lambda: window._nov_inspection_tabs.setCurrentIndex(4)))
        self.table = table_for(window, ["时间", "类型", "环境", "结果", "用时", "报告", ""])
        self.table.setMinimumHeight(4 * 44 + 32)
        self.table.setProperty("measureCellWidgets", True)
        self.table.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        header = self.table.horizontalHeader()
        header.setStretchLastSection(False)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setMinimumSectionSize(46)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.Interactive)
        self.table.setColumnWidth(6, 76)
        self.table.cellDoubleClicked.connect(self._open)
        recent.box.addWidget(self.table, 1)
        self.columns.addWidget(recent, 7)
        self.trend = Card("问题走势")
        legend = QHBoxLayout()
        self.trend_legend = {}
        for level, title in (("P1", "严重"), ("P2", "重要"), ("P3", "优化")):
            square = QFrame()
            square.setObjectName("legendSquare")
            square.setProperty("level", level)
            square.setFixedSize(9, 9)
            key = inline_cell(square, label(f"{level} {title}", "muted"))
            legend.addWidget(key)
            self.trend_legend[level] = key
        legend.addStretch()
        self.trend.box.addLayout(legend)
        self.bars = ProblemBars()
        self.trend.box.addWidget(self.bars, 1)
        footer = QHBoxLayout()
        self.note = label("", "muted")
        self.note.setWordWrap(True)
        footer.addWidget(self.note, 1)
        footer.addWidget(action("历史对比 →", lambda: window.go_to_module("history_compare")))
        self.trend.box.addLayout(footer)
        self.columns.addWidget(self.trend, 5)
        self.rows = []
        self.trend.hide()

    def _open(self, index, _column=0):
        if index < len(self.rows):
            item = self.rows[index]
            if item["run"]:
                self.window._open_historical_task(item["run"])
            elif item["kind"] == BEST_PRACTICE:
                self.window._v5_choose_type(2)
                if item.get("manifest"):
                    self.window._bp_panel.open_saved_result(item["manifest"])
                else:
                    self.window._bp_panel._load_latest()
            else:
                self.window._open_registered_formats(item["formats"])

    def refresh(self, rows, model):
        self.rows = rows[:12]
        self.table.setRowCount(0)
        for item in self.rows:
            elapsed = item["elapsed"]
            index = row(self.table, [local_time(item["stamp"], compact=True), item["kind"], item["scope"],
                item["status"], elapsed_text(elapsed) if elapsed is not None else "—", " · ".join(item["formats"]) or "—", ""])
            self.table.setRowHeight(index, 44)
            self.table.setCellWidget(index, 3, inline_cell(pill(item["status"], item["tone"])))
            if item["formats"]:
                control = action("打开", lambda _=False, formats=item["formats"]: self.window._open_registered_formats(formats))
                control.setProperty("recentOpen", True)
                control.setFixedSize(47, 29)
                control.setToolTip("打开本次巡检报告")
                self.table.setCellWidget(index, 6, inline_cell(control, align=Qt.AlignRight))
        points = [p for p in model.get("trends", []) if not p.get("early")
                  and isinstance(p.get("risk_counts"), dict) and isinstance(p.get("problem_count"), int)][-6:]
        self.trend.setVisible(len(points) >= 2)
        self.bars.set_points(points)
        self.trend_legend["P1"].setVisible(any(p["risk_counts"].get("P1") for p in points))
        if len(points) >= 2:
            first, last = points[0], points[-1]
            diff = last["problem_count"] - first["problem_count"]
            change = ("多" if diff > 0 else "少") + f" {abs(diff)} 类" if diff else "类数不变"
            p2 = [p["risk_counts"].get("P2", 0) for p in (first,last)]
            self.note.setText(f"比 {local_time(first['timestamp'])[5:10]} {change} · P2 {p2[0]} → {p2[1]}")


class StepTrack(QWidget):
    """Draw inspection steps without relaying out the running page on each event."""

    def __init__(self):
        super().__init__()
        self.setFixedHeight(50)
        self.steps = []
        self.active = 0

    def set_stage(self, stage, products, phase):
        self.steps = ["连接", "清单", "主机与网络", "存储与 vSAN", "虚拟机", *products, "判定", "生成报告"]
        head = str(stage).split(":", 1)[0]
        current = next((p for p in products if head.startswith(p.lower() + ".") or head == "collecting_" + p.lower()), None)
        if current:
            self.active = self.steps.index(current)
        elif phase >= 2:
            self.active = len(self.steps) - (1 if phase == 3 else 2)
        elif any(v in head for v in ("vms","vm_objects")):
            self.active = 4
        elif any(v in head for v in ("storage","vsan")):
            self.active = 3
        elif any(v in head for v in ("host","network")):
            self.active = 2
        elif phase:
            self.active = 1
        else:
            self.active = 0
        self.update()

    def paintEvent(self, event):
        if not self.steps:
            return
        from PySide6.QtCore import QPointF
        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        width = self.width() / len(self.steps)
        def center(i):
            return QPointF((i + .5) * width, 14)
        for i in range(1, len(self.steps)):
            painter.setPen(QPen(QColor(COLORS["primary"] if i <= self.active else COLORS["track"]), 2))
            painter.drawLine(center(i - 1), center(i))
        for i, name in enumerate(self.steps):
            done = i < self.active
            active = i == self.active
            painter.setBrush(QColor(COLORS["primary"] if done else COLORS["surface"]))
            painter.setPen(QPen(QColor(COLORS["primary"] if (done or active) else COLORS["border_strong"]), 2))
            painter.drawEllipse(center(i), 6, 6)
            painter.setPen(QColor(COLORS["primary"] if active else COLORS["subtext"]))
            painter.drawText(QRectF(i * width, 23, width, 23), Qt.AlignCenter, name)
