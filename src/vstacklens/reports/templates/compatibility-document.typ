#import "report-style.typ": *
#let data = json("payload.json")
#let meta = data.meta
#show: report-layout.with(title: meta.title, date: meta.report_time)

#text(size: 22pt, fill: navy, weight: "bold")[#meta.title]
#v(3mm)
#text(size: 15pt, weight: "bold")[#meta.scenario_label]
#parbreak()
#if meta.customer != none and str(meta.customer).trim() != "" [客户：#meta.customer。]
#if meta.scenario != "pre" [目标版本 #meta.target.label。]
#meta.time_label：#meta.report_time。
检查范围：#data.scope.clusters 个集群，#data.scope.hosts 台主机，#data.scope.devices.total 个设备。
#if meta.banner != "" { block(fill: surface, inset: 8pt)[#meta.banner] }
#if meta.source_text != "" { block[#meta.source_text #if meta.saved_time != "" { [原数据保存时间：#meta.saved_time] }] }

= 检查结论
#data.summary.conclusion
#parbreak()
处理事项等级：P1 #data.statistics.levels.P1 项，P2 #data.statistics.levels.P2 项，P3 #data.statistics.levels.P3 项。

= 升级清单
#if meta.scenario == "pre" [目标版本 #meta.target.label]
#let upgrades = data.at("upgrade_plan", default: ())
#if upgrades.len() > 0 [
  #report-table(data.upgrade_columns, upgrades.map(row =>
    (row.priority, row.component, row.model, row.current, row.destination, row.scope)),
    columns: (0.75fr, 0.95fr, 2.5fr, 0.75fr, 1.65fr, 1.55fr), row-padding: 2.5pt)
] else [请查看下文需核对的版本和资料。]

#let labels = (A: "需处理", C: "需核对", O: "符合", N: "资料不足", X: "不参与判断")
#let classes = data.statistics.classification
#block(breakable: false)[
  #report-table(("设备归类（每个设备仅计一类）", "数量"),
    ("A", "C", "O", "N", "X").filter(key => classes.at(key) > 0).map(key => (labels.at(key), str(classes.at(key)) + " 个")),
    columns: (3fr, 1fr))
]

== 本次主机范围
#report-table(("集群", "完整主机地址范围"), data.host_groups.map(group =>
  (box[#group.cluster], [#group.count 台：#group.addresses])), columns: (auto, 1fr))

= 处理与核对明细

#for item in data.items {
  let p = item.presentation
  let name = (if item.level == none { "需核对" } else { item.level + " · " + item.when }) + " · " + p.title
  let rows = (("设备与范围", p.facts.join(" · ")),
    ..(("现象", p.phenomenon), ("影响", p.impact), ("建议", p.advice)).filter(row => row.at(1) != ""),
    ..p.versions.map(version => (version.label, version.value)),
    ..p.steps.enumerate().map(((index, step)) => ("处理步骤 " + str(index+1), step.text + " " + step.business)),
    ..item.host_groups.map(group => ("涉及主机", [#box[#group.cluster]（#group.count 台）：#group.addresses])))
  report-table(("内容", name), rows, columns: (1fr, 5fr))
  v(6mm)
}

#let missing-driver = data.nodata.filter(row => row.reason == "driver_reading_missing")
#if data.scope.at("limitations", default: ()).len() > 0 or data.statistics.missing_prerequisites > 0 or missing-driver.len() > 0 {
  heading(level: 1)[检查范围与归类]
  for limit in data.scope.at("limitations", default: ()) { block[#limit] }
  for row in missing-driver { block[#row.count 个设备资料不足。#row.note。] }
  if data.statistics.missing_prerequisites > 0 {
    block[升级前提资料不足：#data.statistics.missing_prerequisites 条。]
  }
}

#if data.at("optional", default: ()).len() > 0 [
  = 可选升级
  #report-table(("服务器型号", "设备型号", "当前版本", "可选版本或原始记录", "台数"), data.optional.map(row =>
    (row.server, row.device, row.current, row.latest + (if row.note != "" { "（" + row.note + "）" } else { "" }), str(row.hosts) + " 台")), columns: (1.5fr, 1.8fr, 1.1fr, 1.8fr, 0.6fr))
]
