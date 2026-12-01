"""Read-only presentation of standard-inspection progress and measured stage durations."""
from collections import deque
from datetime import datetime
from time import monotonic

from PySide6.QtCore import Signal
from PySide6.QtGui import QFont
from PySide6.QtWidgets import QHBoxLayout, QSizePolicy, QVBoxLayout, QWidget

from vstacklens.desktop.ui_components import label


STAGES = ("连接", "采集资产", "检查规则", "生成报告")


def stage_index(stage):
    value = str(stage or "").rsplit(".", 1)[-1]
    if any(marker in value for marker in ("report", "deliver", "finaliz")) or value == "success":
        return 3
    if value.startswith(("executing_rule", "building_finding", "scor")):
        return 2
    if value.startswith(("collect", "building_", "normaliz", "snapshot")):
        return 1
    return 0


def elapsed_text(seconds):
    minutes, seconds = divmod(max(0, int(seconds)), 60)
    return f"{minutes} 分 {seconds:02d} 秒" if minutes else f"{seconds} 秒"


class CurrentPageStack(QWidget):
    """Keep each task stage alive, but size the workspace from the visible one."""

    currentChanged = Signal(int)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        self._pages = []
        self._current = -1
        self._column = QVBoxLayout(self)
        self._column.setContentsMargins(0, 0, 0, 0)

    def addWidget(self, page):
        index = len(self._pages)
        self._pages.append(page)
        page.setParent(self)
        page.hide()
        if self._current == -1:
            self.setCurrentIndex(index)
        return index

    def currentIndex(self):
        return self._current

    def currentWidget(self):
        return self.widget(self._current)

    def widget(self, index):
        return self._pages[index] if 0 <= index < len(self._pages) else None

    def setCurrentIndex(self, index):
        page = self.widget(index)
        if page is None or index == self._current:
            return
        previous = self.currentWidget()
        if previous is not None:
            self._column.removeWidget(previous)
            previous.hide()
        self._current = index
        self._column.addWidget(page)
        vertical = QSizePolicy.Expanding if page.sizePolicy().verticalPolicy() == QSizePolicy.Expanding else QSizePolicy.Maximum
        self.setSizePolicy(QSizePolicy.Expanding, vertical)
        page.show()
        self.updateGeometry()
        self.currentChanged.emit(index)


class StandardStages(QWidget):
    def __init__(self, parent=None, *, clock=monotonic):
        super().__init__(parent)
        self.setObjectName("plainSurface")
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.clock = clock
        self.labels = []
        self.states = []
        self.events = deque(maxlen=4)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 4)
        layout.setSpacing(12)
        for title in STAGES:
            column = QVBoxLayout()
            column.setSpacing(3)
            caption = label(title)
            state = label("未开始", "muted")
            column.addWidget(caption)
            column.addWidget(state)
            layout.addLayout(column, 1)
            self.labels.append(caption)
            self.states.append(state)
        self.reset()

    def reset(self):
        self.started = self.clock()
        self.last_change = self.started
        self.phase = 0
        self.durations = [0.0] * 4
        self.finished = None
        self.failed = False
        self.events.clear()
        self._render()

    def set_phase(self, stage, failed=False):
        now = self.clock()
        phase = stage_index(stage)
        if phase != self.phase:
            self.durations[self.phase] += max(0, now - self.last_change)
            self.last_change = now
            self.phase = phase
        self.failed = failed
        self._render()

    def stop(self, *, successful):
        if self.finished is None:
            self.finished = self.clock()
            self.durations[self.phase] += max(0, self.finished - self.last_change)
        self.failed = not successful
        self._render()

    def _render(self):
        for index, (caption, state) in enumerate(zip(self.labels, self.states)):
            if index < self.phase or self.finished is not None and not self.failed:
                text = "已完成 " + elapsed_text(self.durations[index])
                role = "success"
            elif index == self.phase:
                text = "未完成" if self.finished is not None else "进行中"
                role = "P1" if self.failed else "text"
            else:
                text = "未开始"
                role = "subtext"
            state.setText(text)
            state.setProperty("foreground", role)
            state.style().unpolish(state)
            state.style().polish(state)
            font = QFont(caption.font())
            font.setBold(index == self.phase and self.finished is None)
            caption.setFont(font)

    def elapsed(self):
        return max(0, (self.finished if self.finished is not None else self.clock()) - self.started)

    def record(self, message):
        if not self.events or self.events[-1][1] != message:
            self.events.append((datetime.now().strftime("%H:%M:%S"), message))
        return "\n".join(stamp + "  " + text for stamp, text in self.events)
