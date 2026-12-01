from __future__ import annotations

import argparse
import sys

from .executor.cli import COMMANDS, main as cli_main


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if any(arg.lstrip("\ufeff") in COMMANDS for arg in args):
        return cli_main(args)
    from pathlib import Path

    from PySide6.QtWidgets import QApplication
    from vstacklens.desktop import theme

    from .executor.scenarios import SCENARIOS
    from .store import Repository
    from .ui import DiskMaintenanceWindow

    parser = argparse.ArgumentParser(description="磁盘维护面板，命令行使用 plan、execute、undo 或 exit-maintenance")
    parser.add_argument("--offline", choices=SCENARIOS)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--theme", choices=("light", "dark"), default="light")
    parsed = parser.parse_args(args)
    app = QApplication.instance() or QApplication([sys.argv[0]])
    theme.apply_application_theme(app, parsed.theme)
    window = DiskMaintenanceWindow(repository=Repository(parsed.data_dir), offline=parsed.offline)
    window.resize(1707, 960)
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
