"""Capture the five requested simulation states in the inherited two themes."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description="仅离线模拟执行截图，不连接环境")
    parser.add_argument("--output", required=True)
    parser.add_argument("--batch", choices=("2", "3"), default="2")
    args = parser.parse_args(argv)
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["LOCALAPPDATA"] = str(output / "qa-data")
    from PySide6.QtWidgets import QApplication
    from ..executor.engine import SimulationEngine
    from .window import ExpansionWindow
    app = QApplication.instance() or QApplication([])
    manifest = []

    def ready(fault=None, pause_at_eight=False, execute=True):
        window = ExpansionWindow(offline="standard")
        c = window.controller
        for finding in c.findings:
            if finding.grade == "confirm":
                c.confirm(finding.code, True, "离线截图场景已核对")
        for manual in c.manuals():
            if manual["stage"] == "before":
                c.verify_manual(manual["id"])
        def event(value):
            if pause_at_eight and value.get("step") == 8 and value.get("action") == "步骤完成":
                engine.pause_after_current()
        if execute:
            engine = SimulationEngine(c.snapshot, c.plan, operator="模拟", confirmations=c.confirmations, manual_states=c.manual_states, fault=fault, event_callback=event)
            engine.run()
            window.engine = engine
        window.show_page(8, force=True)
        window.show()
        app.processEvents()
        return window

    for theme_name in ("light", "dark"):
        folder = output / theme_name
        folder.mkdir(parents=True, exist_ok=True)
        states = ((1, "网络规划", None, None, 4), (2, "方案确认", None, None, 7), (3, "执行页", None, None, 8), (4, "失败页", "diskgroup-failure", None, 8), (5, "撤销确认", None, "rollback", 8)) if args.batch == "3" else tuple((*row, 8) for row in ((1, "执行页", None, None), (2, "失败页", "network-failure", None), (3, "最终检查", "mtu", None), (4, "退出维护模式确认", None, "exit"), (5, "撤销确认", None, "rollback")))
        for index, title, fault, dialog_kind, page in states:
            window = ready(fault, dialog_kind == "rollback", execute=page == 8)
            window.show_page(page, force=True)
            window.theme_combo.setCurrentIndex(1 if theme_name == "dark" else 0)
            app.processEvents()
            if dialog_kind:
                target = window.confirmation_dialog(dialog_kind)
                target.show()
                app.processEvents()
            else:
                window.resize(1480, min(14000, max(960, window.scroll.widget().sizeHint().height() + 240)))
                app.processEvents()
                target = window
            path = folder / f"{index:02d}-{title}.png"
            if not target.grab().save(str(path)):
                raise RuntimeError("截图未保存：" + str(path))
            manifest.append({"theme": theme_name, "state": title, "status": window.engine.status if window.engine else "planning", "step": window.engine.current_step if window.engine else 0, "path": str(path)})
            if dialog_kind:
                target.close()
            window.close()
            app.processEvents()
    (output / "模拟执行截图清单.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"screenshots": len(manifest), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
