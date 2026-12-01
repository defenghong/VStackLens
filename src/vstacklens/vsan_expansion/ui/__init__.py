"""Independent desktop planning surface."""


def create_panel(controller=None, offline=None, **options):
    """Embedding entry; the host must already own a QApplication."""
    from .window import ExpansionPanel
    return ExpansionPanel(controller=controller, offline=offline, **options)


def launch(controller=None, offline=None):
    from PySide6.QtWidgets import QApplication
    from .window import ExpansionWindow
    app = QApplication.instance() or QApplication([])
    window = ExpansionWindow(controller=controller, offline=offline)
    window.show()
    return app.exec()
