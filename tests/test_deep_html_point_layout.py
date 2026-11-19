"""Exercise saved Deep HTML with synthetic long content and reserved object names."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess

from test_deep_report_view import real_log_analysis
from vstacklens.reports.deep_view import build_deep_view
from vstacklens.reports.report_template import render_view


def test_timeline_names_points_and_history_tables_survive_real_browser_layout(tmp_path):
    dataset, analysis = real_log_analysis()
    base = build_deep_view(analysis, dataset)
    names = ["sub", "constructor", "__proto__", "toString"]
    saved_lanes = [*names, "对象资料不足", "未关联到具体对象"]
    paths = []
    for shape in ("strings", "objects", "inferred"):
        view = deepcopy(base)
        view["findings"][0]["id"] = "constructor"
        view["findings"][0]["objects"] = [{"name": name, "type": "主机"} for name in names]
        view["findings"][0]["objectsSummary"] = "、".join(names)
        view["timeline"] = {
            "start": "2026-11-01 00:00", "end": "2026-11-12 00:00",
            "events": [
                {"lane": name, "time": f"2026-11-05 0{index}:00", "type": "event",
                 "text": f"人工事件 {index}", "finding": "constructor"}
                for index, name in enumerate(saved_lanes)
            ],
        }
        if shape != "inferred":
            view["timeline"]["lanes"] = saved_lanes if shape == "strings" else [{"id": name, "sub": "保存的对象"} for name in saved_lanes]
        history = {
            "title": "主机异常断电或重启", "objectsSummary": "示例主机", "period": "2026-10-28 03:20 至 2026-11-02 22:05",
            "state": "历史记录", "recovery": "已保存记录供复核", "symptom": "人工异常记录", "meaning": "人工验证材料", "advice": "核对原始材料",
            "object_records": [], "incident_rows": [
                ["2026-10-28 03:20", "主机重启后关联的虚拟机操作", "首次 2026-10-28 03:20:01，最近一次 2026-10-28 03:25:22"],
            ],
        }
        view["historical_attention"] = [
            history,
            {**history, "title": "操作期间多项任务失败", "objectsSummary": "、".join("人工对象-" + "long-name-" * 12 + str(index) for index in range(20)),
             "incident_rows": []},
        ]
        path = tmp_path / f"{shape}.html"
        path.write_text(render_view("deep", view), encoding="utf-8")
        paths.append(str(path))

    runtime = Path(os.environ.get("VSTACKLENS_TEST_NODE",
                   r"<本机路径>"))
    script = r"""
const {chromium} = require("playwright");
const {pathToFileURL} = require("url");
(async () => {
  const context = await chromium.launchPersistentContext(process.argv[1], {
    executablePath: "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
    headless: true, viewport: {width: 1440, height: 1000},
    args: ["--disable-background-networking", "--disable-component-update", "--disable-sync",
           "--no-first-run", "--no-default-browser-check", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost"]
  });
  const errors = [], results = [];
  let blocked = 0;
  await context.route(/^https?:/, route => { blocked++; return route.abort(); });
  try {
    const page = await context.newPage();
    page.on("pageerror", error => errors.push(String(error)));
    page.setDefaultTimeout(10000);
    for (const path of JSON.parse(process.argv[2])) {
      await page.goto(pathToFileURL(path).href + "#data=constructor");
      await page.waitForSelector("#tl .mkb");
      for (const width of [1440, 390]) {
        await page.setViewportSize({width, height: 1000});
        await page.selectOption("#tl-obj", "");
        await page.waitForTimeout(30);
        const actual = await page.evaluate(() => {
          const lines = cell => {
            const range = document.createRange(); range.selectNodeContents(cell);
            return new Set([...range.getClientRects()].map(rect => Math.round(rect.top))).size;
          };
          const incident = [...document.querySelectorAll(".incident-table tbody tr")].flatMap(row =>
            [row.cells[0], row.cells[2]].map(cell => ({lines: lines(cell), whitespace: getComputedStyle(cell).whiteSpace})));
          const fields = [...document.querySelectorAll(".history-fields tbody tr")].map(row => ({
            label: row.cells[0].textContent, lines: lines(row.cells[0]), width: row.cells[0].getBoundingClientRect().width,
            contentOverflows: row.cells[1].scrollWidth > row.cells[1].clientWidth + 1
          }));
          return {
            labels: [...document.querySelectorAll(".tl-row:not(.axis) .tl-label")].map(el => el.childNodes[0].textContent),
            nativeFunctions: document.querySelector("#tl").textContent.includes("[native code]"),
            points: [...document.querySelectorAll("#tl .mkb")].map(el => {
              const point = el.getBoundingClientRect(), track = el.parentElement.getBoundingClientRect();
              return point.width > 0 && point.height > 0 && point.left >= track.left - 24 && point.left <= track.right + 24;
            }),
            options: [...document.querySelectorAll("#f-obj option")].map(el => el.textContent),
            incident, fields,
            headers: [...document.querySelector(".history-fields thead").querySelectorAll("th")].map(el => el.textContent)
          };
        });
        await page.selectOption("#tl-obj", "constructor");
        await page.locator("#tl .mkb[data-ev]").click();
        actual.selectedDetail = await page.locator("#tl-detail").innerText();
        await page.selectOption("#tl-obj", {label: "未关联到具体对象"});
        await page.locator("#tl .mkb[data-ev]").click();
        actual.unlinkedDetail = await page.locator("#tl-detail").innerText();
        results.push({...actual, width, path});
      }
    }
    console.log(JSON.stringify({errors, blocked, results}));
  } finally { await context.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
"""
    completed = subprocess.run(
        [str(runtime / "bin/node.exe"), "-e", script, str(tmp_path / "edge-profile"), json.dumps(paths)],
        env={**os.environ, "NODE_PATH": str(runtime / "node_modules")},
        capture_output=True, encoding="utf-8", timeout=60,
    )
    assert completed.returncode == 0, completed.stderr
    proof = json.loads(completed.stdout)
    assert not proof["errors"]
    assert len(proof["results"]) == 6
    for result in proof["results"]:
        assert set(result["labels"]) == {*names, "未关联到具体对象", "未关联到具体对象（对象名）"}
        assert not result["nativeFunctions"]
        assert len(result["points"]) == 6 and all(result["points"])
        assert "未关联到具体对象" in result["unlinkedDetail"] and "人工事件 4" in result["unlinkedDetail"]
        assert set(names) <= set(result["options"])
        assert "constructor" in result["selectedDetail"] and "人工事件 1" in result["selectedDetail"]
        assert result["headers"] == ["项目", "内容"]
        assert result["incident"] and all(row["lines"] == 1 and row["whitespace"] == "nowrap" for row in result["incident"])
        assert all(row["lines"] == 1 and row["width"] >= 90 and not row["contentOverflows"] for row in result["fields"])
