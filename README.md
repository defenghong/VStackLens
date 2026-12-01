# VStackLens

Local VMware/vSphere inspection engine, customer HTML/Word/PDF report pipeline, and offline Windows desktop entry point.

## Current Scope

- Current builtin vSphere rulepack: 67 real default-executable rules.
- The customer delivery outputs are offline HTML, Word `.docx`, and PDF reports.
- CLI remains the primary automation entry point for delivery engineers and scripted validation.
- The desktop UI is the local Windows entry point for customer-operated vCenter inspections and standalone VMware support bundle log analysis.
- No SaaS backend, web login system, or PowerPoint generation is provided by this local standard inspection workflow.

## Report Outputs

Every customer delivery run writes a local report directory that can be opened offline by double-clicking `index.html`.

```text
report-package/
  index.html
  assets/
    report.css
    report.js
  data/
    customer_report_payload.json
```

The delivery package does not expose debug JSON such as raw inspection results, rule catalog dumps, or internal execution metadata.

When Word output is enabled, the `.docx` report is generated alongside the HTML report package. The Word report covers the core customer handoff content but does not include the HTML report's interactive filters.

Standalone log analysis writes a separate HTML report directory and Word `.docx` report. Log analysis reports are stored independently from virtualization health inspection results.

## Commands

```powershell
python -m vstacklens.cli init-db --db .\data\vstacklens.db
python -m vstacklens.cli validate-rules --rulepack .\rulepacks\builtin-vsphere-v1
python -m vstacklens.cli run-mock --db .\data\vstacklens.db --rulepack .\rulepacks\builtin-vsphere-v1 --fixture .\tests\fixtures\inventory_fail.json --report-dir .\out\report-package --docx-out .\out\report.docx --zip-report
```

Generate a vCenter customer HTML report package and Word report:

```powershell
python -m vstacklens.cli run-vcenter `
  --db .\data\real-vcenter.db `
  --vcenter vcsa01.example.com `
  --username administrator@vsphere.local `
  --password-prompt `
  --customer-name "未指定客户" `
  --site-name "未指定站点" `
  --rulepack .\rulepacks\builtin-vsphere-v1 `
  --report-dir .\out\report-package `
  --docx-out .\out\report.docx `
  --zip-report
```

Use `--customer-name` and `--site-name` to set the report heading for a customer handoff. If they are omitted, VStackLens uses safe placeholders: `未指定客户` and `未指定站点`. CLI validation should prefer normal TLS verification; only add `--ssl-no-verify` in a test environment or when the customer explicitly approves it.

## Desktop vCenter Inspection

Install the optional desktop dependency before launching the UI:

```powershell
python -m pip install -e ".[desktop]"
python -m vstacklens.cli desktop
```

In the desktop app, a customer only needs to enter:

- vCenter 地址
- 用户名
- 密码
- 客户名称
- 报告名称
- 报告输出目录

The desktop app normalizes an IP or host name to the vCenter HTTPS API endpoint. Standard desktop inspections verify certificates; certificate failures do not automatically downgrade verification.

Desktop inspections use the full vSphere SDK / pyVmomi collection path. If SDK access is unavailable, VStackLens generates a connection diagnostic report with customer-readable guidance instead of producing an inventory inspection report.

After a desktop inspection completes, the report center opens available HTML, Word and PDF reports. PowerPoint is not an export format.

The environment archive reuses existing customer/site/vCenter identifiers. Register or edit an environment, then open its assets, risks, history or reports with its scope retained. Disabling a profile blocks new inspections but preserves history. Historical collection results are not live connection status. Passwords remain session-only; switching inspection targets clears the previous password.

The inspection center also provides serial batch standard inspections from environment profiles. Each target needs separate session credentials and produces independent HTML, Word and PDF reports. Cross-customer duplicate addresses and unknown/changed remote identity are blocked. Progress completion is not delivery success; collection, analysis and delivery are shown separately. Cancel and window close stop later targets and wait for cooperative shutdown. Interrupted batches are recorded but never automatically resumed. Batch operation does not save or overwrite the single-target desktop form.

## Desktop VMware Log Analysis

Log analysis is an independent first-level desktop module. It is not a subflow of vCenter inspection and does not reuse the online vCenter inspection entry point.

For log analysis, a customer only needs to provide:

- VMware support bundle ZIP log package
- Problem description
- Customer name
- Report name
- Report output directory

The log analysis workflow does not connect to vCenter and does not ask for a vCenter username or password. Its output is an independent HTML / Word log analysis report and is not written into `inspection_runs`, `inventory_objects`, `findings`, or the health inspection report table.

Desktop defaults do not depend on the current working directory:

- SQLite database: `%LOCALAPPDATA%\VStackLens\data\vstacklens-desktop.db`
- Reports: `%LOCALAPPDATA%\VStackLens\reports`
- Desktop config: `%LOCALAPPDATA%\VStackLens\config\desktop_config.json`
- Rulepack: bundled `rulepacks\builtin-vsphere-v1`

Desktop information architecture in M3:

- Dashboard
- 环境档案
- 巡检中心
- 日志分析
- 风险中心
- 资产中心
- 历史对比
- 报告中心
- 健康基线
- 系统设置
- 关于软件

Capacity, performance, network, storage, and security checks are not separate first-level desktop modules. They are capability areas inside the `巡检中心` module. Log analysis is separate from those inspection capabilities.

The UI calls `InspectionService` only. It does not directly operate collectors, rule executors, scoring, or report builders.

## 快照未附带的数据

本仓库不含 Broadcom 兼容性数据（VCG/vSAN HCL）、KB 抓取索引或真实采集样本。程序支持按厂商授权在线下载或从本地导入 HCL。构建完整安装包及运行依赖这些数据的测试时，请先在本机补齐所需输入。依赖未附带样本的测试不随本快照分发。
