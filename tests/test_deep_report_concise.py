import json
import os
from pathlib import Path
import re
import subprocess

import pymupdf

from test_deep_report_view import real_log_analysis
from vstacklens.deep.contracts import DeepCategory
from vstacklens.reports.deep_inspection import render_deep_html, render_deep_pdf
from vstacklens.reports.deep_view import build_deep_view


def test_trend_is_consistent_in_overview_list_detail_and_customer_pdf(tmp_path):
    dataset, analysis = real_log_analysis()
    finding = analysis.report.findings[0].model_copy(update={'category': DeepCategory('trend')})
    analysis.report.findings = [finding]
    snapshot = analysis.report.model_dump()
    view = build_deep_view(analysis, dataset)
    assert view['statistics']['handle'] == 0 and view['statistics']['trend'] == 1
    assert sum(view['statistics']['levels'].values()) == 0 and view['findings'][0]['level'] is None
    html = render_deep_html(view, tmp_path / 'trend')
    pdf = render_deep_pdf(view, html.parent / (html.stem + '.pdf'))
    with pymupdf.open(pdf) as document:
        content = ''.join(page.get_text() for page in document)
    assert re.search(r'趋势关注\s*1', content)
    assert not re.search(r'P[123]\s*[· ]*发现\s*1', content)
    assert '客户：未指定' not in content and '维护窗口：' not in content

    runtime = Path(os.environ.get('VSTACKLENS_TEST_NODE',
                   r'<本机路径>'))
    env = {**os.environ, 'NODE_PATH': str(runtime / 'node_modules')}
    script = r'''
const {chromium}=require('playwright');
const {pathToFileURL}=require('url');
(async()=>{
  const browser=await chromium.launch({channel:'msedge',headless:true});
  try {
    const page=await browser.newPage();page.setDefaultTimeout(10000);
    const errors=[];page.on('pageerror',error=>errors.push(String(error)));
    await page.route(/^https?:/,route=>route.abort());
    await page.goto(pathToFileURL(process.argv[1]).href);
    await page.waitForSelector('#conclusion h2');
    const actual=await page.evaluate(()=>({
      overview:document.querySelector('#conclusion').innerText,
      group:document.querySelector('.layer[data-layer="trend"] h3').innerText,
      detail:document.querySelector('.layer[data-layer="trend"] .f-no').innerText,
      badge:document.querySelector('.layer[data-layer="trend"] .badge').innerText,
      labels:[...document.querySelectorAll('#conclusion .k-label')].map(x=>x.innerText)
    }));
    console.log(JSON.stringify({...actual,errors}));
  } finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1});
'''
    result = subprocess.run([str(runtime / 'bin/node.exe'), '-e', script, str(html)],
                            env=env, capture_output=True, text=True, encoding='utf-8', timeout=40)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    assert actual['errors'] == []
    assert '趋势关注 1 项' in actual['overview']
    assert actual['group'] == '趋势' and actual['detail'] == '趋势关注 1' and actual['badge'] == '趋势'
    assert '已影响业务' not in actual['labels'] and '维护窗口' not in actual['labels']
    assert '待确认' not in actual['overview'] and '未确认' not in actual['overview']
    assert analysis.report.model_dump() == snapshot and finding.display_priority == 'P2'


def test_generic_steps_and_impact_do_not_fill_empty_details():
    dataset, analysis = real_log_analysis()
    analysis.report.findings[0].impact_text = '可能影响性能或可用性，需要针对性复核。'
    analysis.report.findings[0].verification_guidance = '核对本项对象、记录时间与相关证据。只读核对不影响业务。'
    view = build_deep_view(analysis, dataset, customer='未指定客户')
    assert view['meta']['customer'] == ''
    assert view['findings'][0]['effect'] == '' and view['findings'][0]['advice'] == ''
    assert view['findings'][0]['steps'] == []


def test_each_log_timeline_point_names_the_event_without_repeating_the_finding_paragraph():
    dataset, analysis = real_log_analysis()
    view = build_deep_view(analysis, dataset)
    events = view['timeline']['events']
    assert len(events) > 3
    assert all(event['text'] == analysis.report.findings[0].title for event in events)
    assert all(event['time'] and event['finding'] == view['findings'][0]['id'] for event in events)


def test_failed_connection_with_unavailable_log_has_unknown_asset_scope_and_no_green_state(tmp_path):
    from test_deep_completeness import log_record, sample_dataset
    from vstacklens.deep.contracts import DeepEntity, DeepReport

    dataset = sample_dataset()
    record = log_record(dataset, 'vpxd', [], log_status='unavailable', read_complete=False)
    record.entity = DeepEntity(type='vCenter', stable_id='offline-vc', display_ref='vc.invalid')
    dataset.records = [record]
    dataset.collection_log = [{'action': 'connection', 'status': 'timeout'}]
    dataset.manifest.scope = {'hosts': 0, 'vms': 0, 'clusters': 0, 'datastores': 0}
    view = build_deep_view(DeepReport(), dataset)
    assert view['summary']['data_state'] == 'unavailable'
    assert all(item['value'] == '资料不足' for item in view['environment']['kpis'])
    html = render_deep_html(view, tmp_path / 'failed-scope')
    runtime = Path(os.environ.get('VSTACKLENS_TEST_NODE',
                   r'<本机路径>'))
    script = r'''
const {chromium}=require('playwright');const {pathToFileURL}=require('url');
(async()=>{const browser=await chromium.launch({channel:'msedge',headless:true});
try {const page=await browser.newPage();const errors=[];page.on('pageerror',e=>errors.push(String(e)));
await page.route(/^https?:/,route=>route.abort());await page.goto(pathToFileURL(process.argv[1]).href);
await page.waitForSelector('#scope .scope-grid');const actual=await page.evaluate(()=>{
const element=document.querySelector('.plan-empty');const sample=document.createElement('div');
sample.style.borderLeft='4px solid var(--muted)';document.body.appendChild(sample);
return {scope:[...document.querySelectorAll('#scope .scope-grid .k-value')].map(x=>x.innerText),
unknown:element.classList.contains('unknown'),color:getComputedStyle(element).borderLeftColor,
expected:getComputedStyle(sample).borderLeftColor};});console.log(JSON.stringify({...actual,errors}));
}finally{await browser.close();}})().catch(error=>{console.error(error);process.exitCode=1});
'''
    result = subprocess.run([str(runtime / 'bin/node.exe'), '-e', script, str(html)],
        env={**os.environ, 'NODE_PATH': str(runtime / 'node_modules')}, capture_output=True, text=True,
        encoding='utf-8', timeout=30)
    assert result.returncode == 0, result.stderr
    actual = json.loads(result.stdout)
    assert actual['scope'] == ['资料不足'] * 4 and actual['unknown']
    assert actual['color'] == actual['expected'] and actual['errors'] == []
