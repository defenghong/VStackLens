"""Bounded offline visual QA: ten pages, both inherited themes."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description="只用离线合成场景截图，不连接环境")
    parser.add_argument("--output", required=True)
    parser.add_argument("--scene", default="standard")
    parser.add_argument("--theme", choices=("light", "dark", "both"), default="both")
    args = parser.parse_args(argv)
    output = Path(args.output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["LOCALAPPDATA"] = str(output / "qa-data")
    from PySide6.QtWidgets import QApplication
    from .window import ExpansionWindow, STEPS
    app = QApplication.instance() or QApplication([])
    window = ExpansionWindow(offline=args.scene)
    window.show()
    app.processEvents()
    themes = ("light", "dark") if args.theme == "both" else (args.theme,)
    manifest = []
    for name in themes:
        folder = output / name
        folder.mkdir(parents=True, exist_ok=True)
        window.theme_combo.setCurrentIndex(1 if name == "dark" else 0)
        for index, title in enumerate(STEPS):
            window.resize(1480, 960)
            window.show_page(index, force=True)
            app.processEvents()
            desired = window.scroll.widget().sizeHint().height() + 240
            window.resize(1480, min(14000, max(960, desired)))
            app.processEvents()
            window.scroll.verticalScrollBar().setValue(0)
            path = folder / f"{index + 1:02d}-{title}.png"
            if not window.grab().save(str(path)):
                raise RuntimeError(f"截图保存失败：{path}")
            manifest.append({"scene": args.scene, "theme": name, "page": title, "path": str(path), "width": window.width(), "height": window.height()})
    (output / "截图清单.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    window.close()
    print(json.dumps({"screenshots": len(manifest), "output": str(output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
