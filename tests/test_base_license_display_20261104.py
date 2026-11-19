"""W: saved license facts agree across the desktop and report adapters."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from vstacklens.collection.license_state import fields, SCHEMA
from vstacklens.reports.license_evidence import license_details, license_row, report_license_details

CAPTURED = datetime(2026, 10, 1, 9, tzinfo=timezone.utc)


def evidence(host, kind='perpetual', days=91):
    key='host-1' if host else 'vc-1'
    state={'schema':SCHEMA,'entity_id':key,'vcenter_instance_uuid':'vc-1','assigned':True,
           'query_status':'success','expiration_state':kind,'acquired_at':CAPTURED.isoformat(),
           'expiration_at':(CAPTURED+timedelta(days=days)).isoformat(), 'days_remaining':days,
           'perpetual_evidence':[{'meaning':'explicit_no_expiration','source_path':'LicenseInfo.properties.expirationDate','value':'Never'}]}
    return key, fields(state,host=host)


@pytest.mark.parametrize('host',[False,True])
@pytest.mark.parametrize('days',[-1,0,15,30,31,90,91,365])
def test_dated_license_uses_capture_time_and_recorded_rule_result(host,days):
    key,props=evidence(host,'dated',days)
    row=license_row(props,host=host,object_key=key,name='target',result_status='failed' if days<=90 else 'passed',risk_level='P2')
    assert row['expiry_date']==(CAPTURED+timedelta(days=days)).strftime('%Y-%m-%d')
    assert row['days']==f'{days} 天'
    assert row['status']==('已过期' if days<0 else '即将过期' if days<=90 else '正常')


@pytest.mark.parametrize('host',[False,True])
@pytest.mark.parametrize('case',['perpetual','legacy','unknown','read_failed','not_assigned','parse_failed','evaluation','unparseable','wrong_entity','missing_capture'])
def test_perpetual_proof_and_all_insufficient_cases(host,case):
    key,props=evidence(host)
    prefix='host_license_' if host else 'license_'
    state=props[prefix+'evidence']
    if case=='legacy':props={('host_license_expiration_days' if host else 'license_days_remaining'):999999}
    elif case in {'unknown','read_failed','not_assigned','parse_failed'}:state['expiration_state']=case
    elif case=='evaluation':state['is_evaluation']=True
    elif case=='unparseable':state.update(expiration_state='dated',expiration_at='invalid')
    elif case=='wrong_entity':state['entity_id']='another-target'
    elif case=='missing_capture':state.update(expiration_state='dated',acquired_at=None)
    before=deepcopy(props)
    row=license_row(props,host=host,object_key=key,result_status='passed')
    assert props==before
    expected=('永久授权','不限期','正常') if case=='perpetual' else ('资料不足',)*3
    assert (row['expiry_date'],row['days'],row['status'])==expected
    assert '999999' not in str(row)


def test_report_and_gui_adapters_use_identical_rows():
    key,props=evidence(True)
    record={'rule_id':'VSL-HOST-023','object_key':key,'object_name':'host','result_status':'passed',
            'object_type':'HostSystem','collected_at':CAPTURED.isoformat(),'observed_detail':props}
    report=SimpleNamespace(caliber_inputs={'object_results':[record]},appendix={},asset_inventory={'details':{}})
    assert report_license_details(report)==license_details([record])


def test_dashboard_and_detail_render_projected_license_without_raw_scalar():
    from PySide6.QtWidgets import QApplication,QLabel,QListWidget,QTextEdit,QPushButton
    from vstacklens.desktop.app import MainWindow
    from test_finish_certificate_details_20261102 import gui_item
    app=QApplication.instance() or QApplication([])
    key,props=evidence(True)
    item=gui_item({'rule_id':'VSL-HOST-023','object_type':'HostSystem','object_key':key,'object_name':'host',
        'result_status':'passed','risk_level':'','collected_at':CAPTURED.isoformat(),'raw_evidence':{'observed_detail':props}})
    item.current_observed='999999'
    fake=SimpleNamespace(_check_evidence_items=[item],_asset_records=[],_scope_overview=None,
        dashboard_certificate_summary=QLabel(),dashboard_certificate_list=QListWidget(),
        dashboard_certificate_detail=QTextEdit(),dashboard_certificate_toggle=QPushButton(),check_evidence_detail=QTextEdit())
    for name in ('_desktop_license_details','_desktop_certificate_details','_check_status_key','_check_status_text','_check_category_label','_business_source_label'):
        setattr(fake,name,getattr(MainWindow,name).__get__(fake))
    MainWindow._populate_check_evidence(fake)
    MainWindow._show_check_evidence_detail(fake,item)
    text=fake.dashboard_certificate_detail.toPlainText()+fake.check_evidence_detail.toPlainText()
    assert '永久授权' in text and '不限期' in text and '999999' not in text and 'VSL-' not in text
    assert fake.dashboard_certificate_summary.text()=='已核验 1 项：1 项正常，0 项需关注，0 项异常。'
    assert fake.dashboard_certificate_list.count()==0
    item.raw_evidence={}
    MainWindow._populate_check_evidence(fake)
    assert fake.dashboard_certificate_summary.text()=='已核验 1 项：0 项正常，0 项需关注，0 项异常，1 项资料不足。'


@pytest.mark.parametrize('modern',[False,True])
def test_all_report_formats_share_license_fields_and_hide_internal_values(tmp_path,modern):
    import json
    from docx import Document
    import fitz
    from vstacklens.reports.report_model import CustomerInfo,EnvironmentSummary,HealthScore,ReportData,ReportInfo,RiskSummary
    from vstacklens.reports.document_model import get_document
    from vstacklens.reports.document_pdf import pdf_payload
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.docx_report import DocxReportEngine
    from vstacklens.reports.pdf_report import PdfReportEngine
    key,props=evidence(True)
    if not modern:props={'host_license_expiration_days':999999}
    record={'rule_id':'VSL-HOST-023','object_type':'HostSystem','object_key':key,'object_name':'SYN-HOST',
            'result_status':'passed','collected_at':CAPTURED.isoformat(),'observed_detail':props}
    report=ReportData(report_info=ReportInfo(report_id='syn',run_id='syn',generated_at=CAPTURED.isoformat()),
        customer_info=CustomerInfo(customer_name='离线合成',site_name='test',vcenter='synthetic.invalid'),
        environment_summary=EnvironmentSummary(scope_statement='授权显示测试',checked_object_total=1),
        health_score=HealthScore(score=None,grade='',explanation='资料不足'),risk_summary=RiskSummary(),findings=[],
        caliber_inputs={'object_results':[record]},
        asset_inventory={'details':{'HostSystem':[{'object_key':key,'object_name':'SYN-HOST','properties':props}]}})
    document=get_document(report,{})
    table=next(node for section in document['sections'] if section.get('kind')=='environment'
               for node in section['blocks'] if node['id']=='license-expiry-details')
    expected=['SYN-HOST','永久授权','不限期','正常'] if modern else ['SYN-HOST','资料不足']
    assert table['rows'][0]['cells']==expected
    assert '999999' not in json.dumps(document,ensure_ascii=False)
    assert '999999' not in json.dumps(pdf_payload(document),ensure_ascii=False)
    HtmlReportPackageBuilder().render(report,{},tmp_path/'html')
    word=DocxReportEngine().render(report,tmp_path/'report.docx')
    pdf=PdfReportEngine().render(report,tmp_path/'report.pdf',report_context={})
    body='\n'.join(p.text for p in Document(word).paragraphs)+'\n'+'\n'.join(c.text for t in Document(word).tables for r in t.rows for c in r.cells)
    with fitz.open(pdf) as reader:
        pdf_text='\n'.join(page.get_text() for page in reader).replace('\u200b','')
    for text in (body,pdf_text):
        assert '999999' not in text and 'VSL-' not in text
    for value in expected:assert value in body
    assert '授权到期核验' in pdf_text and 'SYN-HOST' in pdf_text
    assert ('永久授权' if modern else '建议在 vCenter 许可管理中核对到期日。') in pdf_text
