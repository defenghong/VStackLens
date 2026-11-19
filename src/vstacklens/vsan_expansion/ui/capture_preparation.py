"""Four bounded offscreen preparation screenshots, synthetic data only."""
import argparse
import json
import os
from pathlib import Path


def main(argv=None):
    parser = argparse.ArgumentParser(description="前置准备离屏截图，不连接环境")
    parser.add_argument("--output",required=True)
    args = parser.parse_args(argv)
    output = Path(args.output).resolve()
    output.mkdir(parents=True,exist_ok=True)
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    os.environ["LOCALAPPDATA"] = str(output/"qa-data")
    from PySide6.QtWidgets import QApplication
    from .window import ExpansionWindow
    app = QApplication.instance() or QApplication([])
    window = ExpansionWindow(offline="standard")
    window.theme_combo.setCurrentIndex(0)
    window.show()
    manifest = []
    def capture(page,name):
        window.resize(1480,1000)
        window.show_page(page,force=True)
        app.processEvents()
        height = window.scroll.widget().sizeHint().height()+260
        window.resize(1480,min(8000,max(1000,height)) if page else 1000)
        app.processEvents()
        window.scroll.verticalScrollBar().setValue(0)
        path = output/(name+".png")
        if not window.grab().save(str(path)): raise RuntimeError("截图失败："+str(path))
        manifest.append({"file":str(path),"page":page,"synthetic":True,"width":window.width(),"height":window.height()})
    capture(0,"01-导航两段")
    window.show_page(3,force=True)
    window.edit_address_field("base.hostname","esxi04-customer")
    window.edit_address_field("base.ntp_servers","192.0.2.124")
    capture(3,"02-地址规划表")
    window.controller.verify_manual("management_network","客户","客户A（离线示例）","已核对控制台管理网络（离线示例）")
    capture(6,"03-前置准备确认两档")
    for finding in window.controller.findings:
        if finding.grade == "confirm": window.controller.confirm(finding.code,True,"离线演练核对")
    for task in window.controller.manuals():
        if task["stage"] == "before" and task.get("tier") == "required":
            window.controller.verify_manual(task["id"],"工程师","工程师A（离线示例）","已核对规划值（离线示例）")
    capture(7,"04-方案确认")
    (output/"截图清单.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding="utf-8")
    window.close()
    print(json.dumps(manifest,ensure_ascii=False))
    return 0


if __name__ == "__main__": raise SystemExit(main())
