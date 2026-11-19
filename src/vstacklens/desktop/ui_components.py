"""Shared November desktop vocabulary. Pure widgets; no database reads."""
from __future__ import annotations
from datetime import datetime,timedelta
import math
from PySide6.QtCore import Qt, Signal, QObject, QEvent, QRectF, QPointF
from PySide6.QtGui import QColor,QPainter,QPen,QPainterPath,QFont
from PySide6.QtWidgets import (QWidget,QFrame,QLabel,QHBoxLayout,QVBoxLayout,QGridLayout,
 QPushButton,QButtonGroup,QTabBar,QTableWidget,QTableWidgetItem,QHeaderView,QSizePolicy,QToolTip)
from vstacklens.desktop.theme import COLORS, SIZES, TYPOGRAPHY


def layout_band(width):
    return 'wide' if width>1240 else 'middle' if width>1000 else 'narrow' if width>880 else 'very_narrow' if width>760 else 'tiny'


class BandController(QObject):
    changed=Signal(str)
    def __init__(self,widget):
        super().__init__(widget);self.widget=widget;self.band=None;widget.installEventFilter(self)
    def eventFilter(self,watched,event):
        if event.type() in (QEvent.Resize,QEvent.Show):
            value=layout_band(max(0,self.widget.width()-36))
            if value!=self.band:self.band=value;self.changed.emit(value)
        return False


def label(text='',role='body',bold=False):
    item=QLabel(str(text));item.setTextFormat(Qt.PlainText);item.setProperty('uiRole',role);font=QFont(item.font());font.setPixelSize({'body':14,'muted':13,'card':15,'cluster':17,'number':26,'detail':17,'stat':22,'inline':20}.get(role,14));font.setBold(bold or role in {'card','cluster','number','detail'});item.setFont(font)
    item.setProperty('foreground','subtext' if role=='muted' else 'text');return item


def action(text,callback=None,*,primary=False,quiet=False,big=False):
    item=QPushButton(text);item.setObjectName('primaryButton' if primary else 'quietButton' if quiet else 'outlineButton')
    if not quiet:item.setFixedHeight(44 if big else SIZES['secondary_button'])
    if callback:item.clicked.connect(callback)
    return item


def top_aligned_card(card):
    """Keep the card at its natural height inside a vertically scrolling column."""
    column = QWidget()
    column.setObjectName("cardColumn")
    layout = QVBoxLayout(column)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(0)
    layout.addWidget(card, 0, Qt.AlignTop)
    layout.addStretch()
    return column


class Card(QFrame):
    def __init__(self,title='',*,tight=False,parent=None):
        super().__init__(parent);self.setObjectName('sectionCard');self.box=QVBoxLayout(self);self.box.setContentsMargins(*( (0,6,0,4) if tight else (16,12,16,12)));self.box.setSpacing(10)
        self.header=QHBoxLayout();self.header.setSpacing(12)
        self.title=label(title,'card');self.header.addWidget(self.title);self.header.addStretch()
        if title:self.box.addLayout(self.header)
    def add_action(self,text,callback):self.header.addWidget(action(text,callback,quiet=True))


class CategoryTag(QLabel):
    def __init__(self, text, parent=None, *, severity=None, fit=False):
        super().__init__(text, parent)
        self.setObjectName("categoryTag")
        self.setProperty("severity", severity)
        self.setAlignment(Qt.AlignCenter)
        self.setContentsMargins(5, 0, 5, 0)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        if fit:
            self.setMinimumHeight(20)
        else:
            self.setFixedSize(62, 20)


class TextTabs(QTabBar):
    def __init__(self,names=(),parent=None):
        super().__init__(parent);self.setObjectName('textTabs');self.setDrawBase(False);self.setExpanding(False);self.setUsesScrollButtons(True)
        for name in names:self.addTab(name)


class UsageBar(QWidget):
    def __init__(self,value=None,*,threshold=70,height=8,parent=None):
        super().__init__(parent);self.setObjectName('plainSurface');self.value=value;self.threshold=threshold;self.bar_height=height;self.setMinimumWidth(40);self.setFixedHeight(height+10);self.setSizePolicy(QSizePolicy.Expanding,QSizePolicy.Fixed)
    def set_value(self,value):self.value=value;self.update()
    def paintEvent(self,event):
        p=QPainter(self);p.setRenderHint(QPainter.Antialiasing);r=QRectF(0,5,max(1,self.width()-2),self.bar_height)
        p.setPen(QPen(QColor(COLORS['border']),1));p.setBrush(QColor(COLORS['sunk']));p.drawRect(r)
        if not isinstance(self.value,(int,float)) or not math.isfinite(self.value):return
        role='P1' if self.value>=getattr(self,'danger_threshold',101) else 'P2' if self.value>=self.threshold else 'subtext'
        role=getattr(self,'fill_role',role)
        p.setPen(Qt.NoPen);p.setBrush(QColor(COLORS[role]));p.drawRect(QRectF(r.left()+1,r.top()+1,max(0,(r.width()-2)*min(100,max(0,self.value))/100),max(1,r.height()-2)))
        for value in getattr(self,'markers',()):
            x=r.left()+r.width()*value/100;p.setPen(QPen(QColor(COLORS['border_strong']),1));p.drawLine(QPointF(x,r.top()-3),QPointF(x,r.bottom()+3))
        if self.value>100:
            p.setPen(QPen(QColor(COLORS['text']),2));p.drawLine(QPointF(r.right(),r.top()-4),QPointF(r.right(),r.bottom()+4))


_NOT_LOADED = object()


def _usage_value(value):
    if value is _NOT_LOADED:
        return ""
    if value is None:
        return "资料不足"
    return f"{value:.0f}%"


class UsageCell(QWidget):
    def __init__(self, value=_NOT_LOADED, threshold=70, parent=None):
        super().__init__(parent)
        self.setObjectName("plainSurface")
        box = QHBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(8)
        bar = UsageBar(value if value is not _NOT_LOADED else None, threshold=threshold, height=6)
        bar.setFixedWidth(64)
        box.addWidget(bar)
        self.value = label(_usage_value(value))
        self.value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.value.setMinimumWidth(34)
        box.addWidget(self.value)
        box.addStretch()


class Meter(QWidget):
    def __init__(self, name, value=_NOT_LOADED, detail="", *, threshold=70, below="", parent=None):
        super().__init__(parent)
        self.setObjectName("plainSurface")
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(2)
        title = label(name)
        title.setMinimumWidth(104)
        grid.addWidget(title, 0, 0)
        number = None if value is _NOT_LOADED else value
        self.bar = UsageBar(number, threshold=threshold)
        grid.addWidget(self.bar, 0, 1)
        self.percent = label(_usage_value(value), bold=True)
        self.percent.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.percent.setMinimumWidth(48)
        grid.addWidget(self.percent, 0, 2)
        self.detail = label(detail if number is not None else "", "muted")
        self.detail.setMinimumWidth(128)
        grid.addWidget(self.detail, 0, 3)
        grid.setColumnStretch(1, 1)
        if below and number is not None:
            note = label(below, "muted")
            note.setWordWrap(True)
            grid.addWidget(note, 1, 1, 1, 3)
            if number > 100:
                note.setProperty("foreground", "P1")
                self.percent.setProperty("foreground", "P1")

    def compact(self, on):
        self.detail.setMinimumWidth(112 if on else 128)


class MetricCell(QFrame):
    clicked = Signal(str)

    def __init__(self, key, title, parent=None):
        super().__init__(parent)
        self.key = key
        self.setObjectName("kpiCell")
        self.setCursor(Qt.PointingHandCursor)
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(16, 10, 16, 10)
        self.box.setSpacing(3)
        self.heading = label(title, "muted")
        self.value = label("", "number")
        self.unit = label("", "muted")
        self.note = label("", "muted")
        self.note.setWordWrap(False)
        self.note.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.box.addWidget(self.heading)
        line = QHBoxLayout()
        line.setSpacing(4)
        line.addWidget(self.value, 0, Qt.AlignBaseline)
        line.addWidget(self.unit, 0, Qt.AlignBaseline)
        line.addStretch(1)
        self.box.addLayout(line)
        self.box.addWidget(self.note)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.clicked.emit(self.key)
        super().mouseReleaseEvent(event)

    def set_value(self, value, unit="", note="", role="text"):
        missing = value is None or value == "资料不足"
        self.value.setText("资料不足" if missing else str(value))
        self.unit.setText("" if missing else unit)
        self.value.setProperty("foreground", "subtext" if value in (0, "0") else role)
        self.note.setText("" if missing else note)
        self.note.setToolTip(self.note.text())
        self.value.style().unpolish(self.value)
        self.value.style().polish(self.value)


class KpiGrid(QFrame):
    clicked=Signal(str)
    def __init__(self,items,parent=None):
        super().__init__(parent);self.setObjectName('kpiGrid');self.grid=QGridLayout(self);self.grid.setContentsMargins(0,0,0,0);self.grid.setSpacing(0);self.cells={}
        for key,title in items:
            cell=MetricCell(key,title);cell.clicked.connect(self.clicked);self.cells[key]=cell
        self.set_band('wide')
    def set_band(self,band):
        columns=2 if band=='tiny' else 3 if band=='very_narrow' else 6
        for col in range(6):self.grid.setColumnStretch(col,1 if col<columns else 0)
        for i,cell in enumerate(self.cells.values()):
            self.grid.removeWidget(cell);self.grid.addWidget(cell,i//columns,i%columns)
            self.grid.setColumnStretch(i%columns,1)
            cell.setProperty('divider',i%columns!=0);cell.box.setContentsMargins(*( (12,8,12,8) if band!='wide' else (16,10,16,10)))
            cell.value.setProperty('compact',band!='wide');cell.value.style().unpolish(cell.value);cell.value.style().polish(cell.value)
            font=QFont(cell.value.font());font.setPixelSize(26 if band=='wide' else 22);cell.value.setFont(font)
            cell.style().unpolish(cell);cell.style().polish(cell)


class TrendPlot(QWidget):
    def __init__(self, *, stacked=False, parent=None):
        super().__init__(parent)
        self.setObjectName("plainSurface")
        self.points = []
        self.threshold = None
        self.forecast = None
        self.unit = ""
        self.stacked = stacked
        self.setFixedHeight(180)
        self.setMinimumWidth(0)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setMouseTracking(True)
        self._hover = []

    def set_series(self, points, threshold=None, forecast=None, unit=None):
        self.points = points
        self.threshold = threshold
        self.forecast = forecast
        self.unit = unit if unit is not None else "%" if threshold is not None else ""
        self.update()

    def paintEvent(self, event):
        from vstacklens.application.home_view import date_value, number
        from vstacklens.application.trend_view import integer_ticks, forecast_date

        painter = QPainter(self)
        painter.setRenderHint(QPainter.Antialiasing)
        font = QFont(self.font())
        font.setPixelSize(13)
        painter.setFont(font)
        box = QRectF(44, 14, max(1, self.width() - 62), max(1, self.height() - 64))
        self._hover = []
        if not self.points:
            return
        future = forecast_date(self.points, self.forecast) if not self.stacked else None
        if self.stacked:
            values = [sum((row.get("risk_counts") or {}).get(key, 0) for key in ("P1", "P2", "P3"))
                      for row in self.points]
        else:
            values = [row.get("value") for row in self.points if number(row.get("value")) is not None]
            if not values:
                return
            if future is not None and self.threshold is not None:
                values.append(self.threshold)
        ticks = integer_ticks(values, percent=self.unit == "%")
        maximum = ticks[-1]
        for value in ticks:
            y = box.bottom() - box.height() * value / maximum
            painter.setPen(QPen(QColor(COLORS["border"]), 1))
            painter.drawLine(QPointF(box.left(), y), QPointF(box.right(), y))
            painter.setPen(QColor(COLORS["subtext"]))
            caption = str(value) + ("%" if self.unit == "%" else "")
            painter.drawText(QRectF(0, y - 9, 38, 18), Qt.AlignRight, caption)
        if self.stacked:
            self._paint_stacked(painter, box, maximum)
        else:
            dated = [(row, date_value(row.get("timestamp"))) for row in self.points]
            dates = [date for row, date in dated if date is not None and number(row.get("value")) is not None]
            if not dates:
                return
            first, last = min(dates), max(dates)
            end_date = future or last
            duration = max(1, (end_date - first).total_seconds())
            segments = []
            segment = []
            for row, stamp in dated:
                value = number(row.get("value"))
                if stamp is None or value is None:
                    if segment:
                        segments.append(segment)
                        segment = []
                    continue
                x = box.left() + (stamp - first).total_seconds() / duration * box.width()
                point = QPointF(x, box.bottom() - value / maximum * box.height())
                segment.append(point)
                self._hover.append((point, row))
            if segment:
                segments.append(segment)
            for segment in segments:
                path = QPainterPath(segment[0])
                for point in segment[1:]:
                    path.lineTo(point)
                area = QPainterPath(path)
                area.lineTo(QPointF(segment[-1].x(), box.bottom()))
                area.lineTo(QPointF(segment[0].x(), box.bottom()))
                area.closeSubpath()
                fill = QColor(COLORS["plot"])
                fill.setAlpha(23)
                painter.fillPath(area, fill)
                painter.strokePath(path, QPen(QColor(COLORS["plot"]), 2))
                painter.setPen(QPen(QColor(COLORS["surface"]), 2))
                painter.setBrush(QColor(COLORS["plot"]))
                for point in segment:
                    radius = 4 if point == segments[-1][-1] else 3
                    painter.drawEllipse(point, radius, radius)
            if self.threshold is not None and self.threshold <= maximum:
                y = box.bottom() - self.threshold / maximum * box.height()
                painter.setPen(QPen(QColor(COLORS["border_strong"]), 1, Qt.DashLine))
                painter.drawLine(QPointF(box.left(), y), QPointF(box.right(), y))
            if future is not None and segments and self.threshold is not None:
                endpoint = QPointF(box.right(), box.bottom() - self.threshold / maximum * box.height())
                painter.setPen(QPen(QColor(COLORS["plot"]), 2, Qt.DashLine))
                painter.drawLine(segments[-1][-1], endpoint)
                painter.drawEllipse(endpoint, 4, 4)
                painter.drawText(
                    QRectF(endpoint.x() - 50, endpoint.y() - 25, 52, 22),
                    Qt.AlignCenter,
                    f"{self.threshold:g}" + self.unit,
                )
            painter.setPen(QColor(COLORS["subtext"]))
            last_x = box.left() + (last - first).total_seconds() / duration * box.width()
            first_y = box.bottom() + (28 if future is not None and last_x - box.left() < 85 else 8)
            painter.drawText(QRectF(box.left(), first_y, 70, 20), Qt.AlignLeft, first.strftime("%m-%d"))
            if future is not None:
                painter.drawText(
                    QRectF(last_x - 35, box.bottom() + 8, 70, 20), Qt.AlignCenter, last.strftime("%m-%d")
                )
            painter.drawText(
                QRectF(box.right() - 70, box.bottom() + 8, 70, 20), Qt.AlignRight, end_date.strftime("%m-%d")
            )

    def _paint_stacked(self, painter, box, maximum):
        band = box.width() / len(self.points)
        width = min(18, band * .65)
        for index, row in enumerate(self.points):
            x = box.left() + band * (index + .5) - width / 2
            y = box.bottom()
            total = 0
            counts = row.get("risk_counts")
            if counts is None:
                painter.fillRect(QRectF(x, y - 3, width, 3), QColor(COLORS["border_strong"]))
                continue
            for level in ("P3", "P2", "P1"):
                value = counts.get(level, 0)
                height = value / maximum * box.height()
                total += value
                if value:
                    painter.fillRect(QRectF(x, y - height, width, max(1, height - 2)), QColor(COLORS[level]))
                    y -= height
            painter.setPen(QColor(COLORS["text"]))
            painter.drawText(QRectF(x - 18, y - 21, width + 36, 20), Qt.AlignCenter, str(total))
        painter.setPen(QColor(COLORS["subtext"]))
        for index, alignment in ((0, Qt.AlignLeft), (-1, Qt.AlignRight)):
            caption = str(self.points[index].get("timestamp", ""))[5:10]
            painter.drawText(QRectF(box.left(), box.bottom() + 8, box.width(), 20), alignment, caption)
        x = box.left()
        levels = [key for key in ("P1", "P2", "P3") if any((r.get("risk_counts") or {}).get(key)
                  for r in self.points)]
        if any(row.get("risk_counts") is None for row in self.points):
            levels.append("early")
        for level in levels:
            color = COLORS["border_strong"] if level == "early" else COLORS[level]
            painter.fillRect(QRectF(x, self.height() - 12, 10, 8), QColor(color))
            caption = "早期巡检，未计数" if level == "early" else level
            painter.drawText(QPointF(x + 15, self.height() - 4), caption)
            x += 140 if level == "early" else 52

    def mouseMoveEvent(self, event):
        for point, row in self._hover:
            if (point - event.position()).manhattanLength() < 12:
                caption = f"{str(row['timestamp'])[:10]}  {row['value']:g}" + self.unit
                QToolTip.showText(event.globalPosition().toPoint(), caption, self)
                return
        QToolTip.hideText()


class TrendCard(Card):
    def __init__(self, data, *, stacked=False, parent=None):
        super().__init__(data["title"], parent=parent)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Maximum)
        self.box.setAlignment(Qt.AlignTop)
        head = QHBoxLayout()
        value = data.get("value")
        unit = data.get("unit", "")
        if value is None:
            caption = "资料不足"
        elif unit == "%":
            caption = f"{value:.1f}".removesuffix(".0") + unit
        else:
            caption = f"{value:g}" + unit
        head.addWidget(label(caption, "stat", True))
        head.addWidget(label(data.get("first_caption", ""), "muted"))
        head.addStretch()
        conclusion = label(data.get("conclusion", ""), "muted")
        conclusion.setWordWrap(True)
        prediction = data.get("forecast") or {}
        if prediction.get("days") is not None and prediction["days"] <= 90:
            conclusion.setProperty("foreground", "P2")
        head.addWidget(conclusion)
        self.box.addLayout(head)
        self.plot = TrendPlot(stacked=stacked)
        self.plot.set_series(data["points"], data.get("threshold"), data.get("forecast"), data.get("unit"))
        self.box.addWidget(self.plot)
