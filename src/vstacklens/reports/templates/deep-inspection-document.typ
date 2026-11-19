#import "report-style.typ": *
#let data = json("payload.json")
#let meta = data.meta
#show: report-layout.with(title: meta.title, date: meta.inspectedAt)
#show heading.where(level: 2): set block(above: 6mm, below: 2mm)

#text(size: 22pt, fill: navy, weight: "bold")[#meta.title]
#v(3mm)
#if meta.customer != "" [客户：#meta.customer。]
巡检时间：#meta.inspectedAt
#if meta.target != "" [· 巡检目标：#meta.target]
#if meta.scopeText != "" { block[#meta.scopeText] }
#if meta.banner != "" { block(fill: surface, inset: 8pt)[#meta.banner] }

= 检查结论
#data.summary.conclusion
#if "log_collection" in data { block[#data.log_collection.summary] }
#if data.summary.at("scope_note", default: "") != "" {
  block[部分资料不足，见配套HTML“巡检范围与资料”。]
}
#if data.summary.at("task_limit", default: "") != "" { block[#data.summary.task_limit] }
#if data.summary.at("network_limit", default: "") != "" { block[#data.summary.network_limit] }
#let uplink-gaps = data.summary.at("uplink_gaps", default: ())
#if uplink-gaps.len() > 0 {
  block[#strong[上联数量资料不足]]
  report-table(("对象", "状态"), uplink-gaps, columns: (2fr, 1fr), row-padding: 3pt)
}
#if data.summary.at("affectedKnown", default: false) {
  block[已影响业务：#data.summary.affectedDisplay 项。]
}
#if data.summary.maintenance.at("known", default: false) {
  block[维护窗口：#data.summary.maintenance.value。]
}

#let when = (P1: "本周内", P2: "本月内", P3: "下次维护窗口")
#let actions = data.findings.filter(finding => finding.layer != "trend")
#if actions.len() > 0 {
  heading(level: 1)[处理顺序]
  report-table(("等级与时限", "发现", "涉及对象"), actions.map(finding => {
    let objects = finding.at("objects", default: ())
    (finding.level + " · " + when.at(finding.level), finding.title,
      if objects.len() > 0 { str(objects.len()) + " 个" } else { finding.objectsSummary })
  }), columns: (1fr, 4fr, 1fr), row-padding: 3pt)
}
#let trends = data.findings.filter(finding => finding.layer == "trend")
#if trends.len() > 0 { block[趋势关注：#trends.map(finding => finding.title).join("；")] }
#if data.standard_findings_count > 0 {
  block[#data.at("standard_count_text", default: "标准巡检另有 " + str(data.standard_findings_count) + " 项问题，见巡检报告。")]
}

#if data.chains.len() > 0 {
  heading(level: 1)[关联分析]
  for chain in data.chains {
    heading(level: 2)[#chain.title]
    for node in chain.nodes {
      block[#strong[#node.domain：#node.object] #node.what #node.time
        #if node.at("standard", default: "") != "" { [巡检报告已列：#node.standard] }]
    }
    block[#chain.conclusion]
  }
}

#if data.findings.len() > 0 { heading(level: 1)[发现详情] }
#for finding in data.findings {
  let trend = finding.layer == "trend"
  let name = (if trend { "趋势关注 " } else { "发现 " }) + str(finding.no)
  let label = (if trend { name } else { finding.level + " · " + name }) + " · " + finding.title
  let content = [
    #heading(level: 2)[#if not trend { badge(finding.level) } #name：#finding.title]
    #finding.objectsSummary
    #parbreak()
    #if finding.symptom != "" { block[#strong[现象：]#finding.symptom] }
    #if finding.at("meaning", default: "") != "" { block[#strong[含义：]#finding.meaning] }
    #if finding.effect != "" { block[#strong[影响：]#finding.effect] }
    #if finding.advice != "" { block[#strong[建议：]#finding.advice] }
    #if finding.steps.len() > 0 {
      strong[处理步骤]
      enum(..finding.steps.map(step => [#step.text #step.at("businessText", default: "")]))
    }
  ]
  let rows = (("涉及对象", finding.objectsSummary),
    ..(("现象", finding.symptom), ("含义", finding.at("meaning", default: "")), ("影响", finding.effect), ("建议", finding.advice)).filter(row => row.at(1) != ""),
    ..finding.steps.enumerate().map(((index, step)) =>
      ("步骤 " + str(index+1), step.text + " " + step.at("businessText", default: ""))))
  report-item(label, content, rows)
  let object-records = finding.at("object_records", default: ())
  if object-records.len() > 0 { report-table(("对象", "记录明细"), object-records, columns: (2fr, 3fr), row-padding: 3pt) }
  let effects = finding.at("incident_rows", default: ())
  if effects.len() > 0 {
    block[#strong[随之发生]]
    report-table(("故障锚点（北京时间）", "事项", "发生时间"), effects, columns: (1fr, 3fr, 2fr), row-padding: 3pt)
  }
}

#let attention = data.at("historical_attention", default: ())
#if attention.len() > 0 { heading(level: 1)[历史关注] }
#for (index, item) in attention.enumerate() {
  heading(level: 2)[历史关注 #(index + 1)：#item.title]
  block[#item.objectsSummary]
  block[#item.period · #item.state]
  if item.at("recovery", default: "") != "" { block[#strong[依据：] #item.recovery] }
  if item.at("symptom", default: "") != "" { block[#strong[现象：] #item.symptom] }
  if item.meaning != "" { block[#strong[含义：] #item.meaning] }
  if item.advice != "" { block[#strong[建议：] #item.advice] }
  let object-records = item.at("object_records", default: ())
  if object-records.len() > 0 { report-table(("对象", "记录明细"), object-records, columns: (2fr, 3fr), row-padding: 3pt) }
  let effects = item.at("incident_rows", default: ())
  if effects.len() > 0 {
    block[#strong[随之发生]]
    report-table(("故障锚点（北京时间）", "事项", "发生时间"), effects, columns: (1fr, 3fr, 2fr), row-padding: 3pt)
  }
}
