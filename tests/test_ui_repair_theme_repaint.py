from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QDialog, QLabel

from vstacklens.desktop import theme


def test_hidden_window_inherits_styles_and_refreshes_runtime_icons_when_shown(qt_application_lifetime):
    app = qt_application_lifetime
    original = theme.current_theme()
    theme.apply_application_theme(app, "dark")

    class Dialog(QDialog):
        def __init__(self):
            super().__init__()
            self.icon_themes = []

        def _refresh_theme_icons(self):
            self.icon_themes.append(theme.current_theme())

    visible, hidden = Dialog(), Dialog()
    visible.show()
    app.processEvents()
    try:
        visible.setUpdatesEnabled(False)
        theme.apply_application_theme(app, "light")
        app.processEvents()
        assert visible.icon_themes[-1] == "light"
        assert not visible.updatesEnabled()
        assert hidden.icon_themes == []
        hidden.show()
        app.processEvents()
        assert hidden.icon_themes == ["light"]
        late_child = QLabel("本地窗口", hidden)
        late_child.ensurePolished()
        assert late_child.palette().color(QPalette.WindowText) == QColor(theme.LIGHT["text"])
        assert hidden.palette().color(QPalette.Window) == QColor(theme.LIGHT["background"])
        assert not hidden.styleSheet() and not late_child.styleSheet()
        assert app.styleSheet() == theme.current_stylesheet()
    finally:
        visible.setUpdatesEnabled(True)
        hidden.close()
        visible.close()
        theme.apply_application_theme(app, original)
