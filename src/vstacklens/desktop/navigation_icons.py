"""Theme-aware navigation line icons drawn from bundled SVG strings."""
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor, QIcon, QPainter, QPixmap, QFont, QFontMetrics
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QStyledItemDelegate, QStyle
from vstacklens.desktop.theme import COLORS, TYPOGRAPHY, SIZES

RUNNING_ROLE = Qt.ItemDataRole.UserRole + 1
COUNT_ROLE = Qt.ItemDataRole.UserRole + 2

PATHS = {
    "brand": '<path d="m12 3 9 4.5-9 4.5-9-4.5L12 3Zm-9 9 9 4.5 9-4.5M3 16.5 12 21l9-4.5"/>',
    "dashboard": '<path d="M3 11 12 3l9 8M5 10v11h5v-7h4v7h5V10"/>',
    "vcenter_management": '<rect x="3" y="3" width="18" height="7" rx="1"/><rect x="3" y="14" width="18" height="7" rx="1"/><path d="M6 6h1m-1 11h1M15 6h3m-3 11h3"/>',
    "inspection_center": '<path d="M9 5H4v16h16V5h-5M8 12l3 3 5-6"/><rect x="9" y="2" width="6" height="5" rx="1"/>',
    "risk_center": '<path d="M12 3 2 21h20L12 3Zm0 6v5m0 3v1"/>',
    "asset_center": '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 4 18 4 18 0V5M3 12c0 4 18 4 18 0"/>',
    "history_compare": '<path d="M4 21V12m8 9V3m8 18V8"/>',
    "report_center": '<path d="M4 2h10l6 6v14H4V2Zm10 0v6h6M8 12h8m-8 4h8"/>',
    "log_analysis": '<circle cx="10" cy="10" r="7"/><path d="m15 15 7 7"/>',
    "upgrade_compat": '<path d="M15 3a6 6 0 0 0-8 8l-5 6a3 3 0 0 0 5 5l6-6a6 6 0 0 0 8-8l-5 5-4-4 3-6Z"/>',
    "vmware_operations": '<rect x="3" y="4" width="18" height="7" rx="1"/><path d="M6 7.5h1m8 0h3M5 15H4a1 1 0 0 0-1 1v4a1 1 0 0 0 1 1h16a1 1 0 0 0 1-1v-4a1 1 0 0 0-1-1h-1m-9-1 2 2 4-4"/>',
    "settings": '<path d="m9 2-1 4-4 1-2 4 3 3-1 4 4 3 4-2 4 2 4-3-1-4 3-3-2-4-4-1-1-4H9Z"/><circle cx="12" cy="12" r="3"/>',
    "theme_light": '<circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5"/>',
    "theme_dark": '<path d="M20.5 15a8.5 8.5 0 0 1-11.4-11A8.5 8.5 0 1 0 20.5 15Z"/>',
    "license": '<circle cx="12" cy="12" r="10"/><path d="M12 10v8m0-12v1"/>',
}

def navigation_icon(module, selected=False, size=None, *, color=None):
    size = size or SIZES["navigation_icon"]
    color = color or COLORS["selected_text" if selected else "subtext"]
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">{PATHS[module]}</svg>'
    pixmap = QPixmap(size * 2, size * 2); pixmap.setDevicePixelRatio(2); pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap); QSvgRenderer(svg.encode()).render(painter, QRectF(0, 0, size, size)); painter.end()
    return QIcon(pixmap)

def group_geometry(font, first=False):
    font = QFont(font); font.setPixelSize(TYPOGRAPHY["navigation_group"])
    text_height = QFontMetrics(font).height()
    line_y = None
    text_top = 6
    return font, line_y, text_top, text_height, text_top + text_height + 4

class NavigationDelegate(QStyledItemDelegate):
    def __init__(self, parent=None, *, grouped=True):
        super().__init__(parent)
        self.grouped = grouped

    def paint(self, painter, option, index):
        module = index.data(Qt.UserRole)
        if self.grouped and not module:
            if not index.data(Qt.DisplayRole):return
            first = index.data(Qt.DisplayRole) == "态势与档案"
            font, line_y, text_top, text_height, _ = group_geometry(option.font, first)
            painter.save()
            if line_y is not None:
                painter.setPen(QColor(COLORS["divider"]))
                y = option.rect.top() + line_y
                painter.drawLine(option.rect.left(), y, option.rect.right(), y)
            painter.setFont(font); painter.setPen(QColor(COLORS["weak"]))
            rect = QRectF(option.rect.left(), option.rect.top()+text_top, option.rect.width(), text_height)
            painter.drawText(rect, Qt.AlignLeft | Qt.AlignTop, str(index.data(Qt.DisplayRole)))
            painter.restore()
            return
        selected = bool(option.state & QStyle.State_Selected)
        painter.save(); painter.setRenderHint(QPainter.Antialiasing)
        if selected or option.state & QStyle.State_MouseOver:
            painter.setPen(Qt.NoPen); painter.setBrush(QColor(COLORS["selection" if selected else "hover"]))
            painter.drawRoundedRect(option.rect, 7, 7)
            if selected:
                painter.setBrush(QColor(COLORS["selected_bar"]))
                painter.drawRoundedRect(QRectF(option.rect.x(), option.rect.y()+6, 3, option.rect.height()-12), 1.5, 1.5)
        size = SIZES["navigation_icon"]; icon_x = option.rect.x() + 12
        icon = index.data(Qt.DecorationRole)
        if icon: icon.paint(painter, icon_x, option.rect.y()+(option.rect.height()-size)//2, size, size)
        font = option.font; font.setPixelSize(TYPOGRAPHY["navigation"]); font.setBold(selected)
        painter.setFont(font); painter.setPen(QColor(COLORS["selected_text" if selected else "text"]))
        inset = 12 + (size + SIZES["navigation_icon_gap"] if icon else 0)
        rect = option.rect.adjusted(inset, 0, -6 if self.grouped else -12, 0)
        if index.data(RUNNING_ROLE):
            painter.setPen(Qt.NoPen)
            painter.setBrush(QColor(COLORS["subtext"]))
            painter.drawEllipse(QRectF(rect.right() - 8, rect.center().y() - 3, 6, 6))
            rect.adjust(0, 0, -16, 0)
            painter.setPen(QColor(COLORS["selected_text" if selected else "text"]))
        count = index.data(COUNT_ROLE)
        if count is not None:
            caption = str(count)
            width = painter.fontMetrics().horizontalAdvance(caption) + 14
            pill = QRectF(rect.right() - width - 6, rect.center().y() - 9, width, 18)
            role = "P2" if module == "risk_center" else "neutral"
            painter.setPen(QColor(COLORS[role+"_border"]))
            painter.setBrush(QColor(COLORS[role+"_bg"]))
            painter.drawRoundedRect(pill, 9, 9)
            painter.setPen(QColor(COLORS[role]))
            painter.drawText(pill, Qt.AlignCenter, caption)
            rect.adjust(0, 0, -width-12, 0)
            painter.setPen(QColor(COLORS["selected_text" if selected else "text"]))
        painter.drawText(rect, Qt.AlignLeft | Qt.AlignVCenter, str(index.data(Qt.DisplayRole)))
        painter.restore()
