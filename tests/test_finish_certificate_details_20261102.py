from copy import deepcopy
from datetime import date,timedelta
from types import SimpleNamespace

import pytest

from vstacklens.application import CheckEvidenceItem
from vstacklens.reports.certificate_details import certificate_details,report_certificate_details
from test_desktop_async_refresh import desktop,dashboard,pump  # noqa: F401


def record(host,days=None,expiry=None,status='passed',level=''):
    prefix='host_' if host else ''
    observed={}
    if days is not None:observed[prefix+'certificate_days_remaining']=days
    if expiry:observed[prefix+'certificate_not_after']=expiry
    return {'rule_id':'VSL-HOST-008' if host else 'VSL-VC-005','object_type':'HostSystem' if host else 'vCenter',
            'object_name':'host' if host else 'vc','object_key':'host-id' if host else 'vc-id',
            'result_status':status,'risk_level':level,'collected_at':'2026-10-01T09:00:00Z',
            'evidence':{'observed_detail':observed},'raw_evidence':{'observed_detail':observed}}


@pytest.mark.parametrize('host',[False,True])
@pytest.mark.parametrize('days',[-1,0,30,31,90,91])
def test_saved_days_and_rule_grade_produce_one_certificate_status(host,days):
    level='P1' if days<=30 else 'P2' if days<=90 else ''
    item=record(host,days,status='failed' if level else 'passed',level=level);before=deepcopy(item)
    row=certificate_details([item])[0]
    assert row['expiry_date']==(date(2026,10,1)+timedelta(days=days)).isoformat()
    assert row['days']==days and row['risk_level']==level
    assert row['status']==('已过期' if days<0 else '即将过期' if level else '正常')
    assert item==before


@pytest.mark.parametrize('host',[False,True])
def test_only_date_both_fields_or_missing_use_capture_date_without_current_clock(host):
    only_date=certificate_details([record(host,expiry='2026-10-31',status='failed',level='P1')])[0]
    assert only_date['days']==30 and only_date['status']=='即将过期'
    both=certificate_details([record(host,31,'2026-11-01',status='failed',level='P2')])[0]
    assert both['days']==31 and both['expiry_date']=='2026-11-01'
    missing=certificate_details([record(host,status='unavailable')])[0]
    assert missing['days'] is None and not missing['expiry_date'] and missing['status']=='资料不足'


def gui_item(item):
    return CheckEvidenceItem(result_id=item['object_key'],rule_id=item['rule_id'],rule_name='证书',
        result_status=item['result_status'],risk_level=item['risk_level'],object_type=item['object_type'],
        object_name=item['object_name'],current_observed='',expected_state='',evidence_summary='',threshold='',source_path='',
        collected_at=item['collected_at'],explanation='',raw_evidence=deepcopy(item['raw_evidence']),has_structured_evidence=True,
        object_key=item['object_key'])


def test_report_and_gui_adapters_produce_identical_four_fields():
    items=[record(False,596),record(True,expiry='2031-05-25')]
    report=SimpleNamespace(caliber_inputs={'object_results':items},appendix={},asset_inventory={'details':{}},
                           report_info=SimpleNamespace(generated_at='2026-10-01T09:00:00Z'))
    assert report_certificate_details(report)==certificate_details([gui_item(item) for item in items])


def test_legacy_capture_metadata_is_bound_to_stable_key_with_duplicate_names():
    assets={'HostSystem':[{'object_key':'a','object_name':'same','properties':{'host_certificate_days_remaining':10}},
                          {'object_key':'b','object_name':'same','properties':{'host_certificate_days_remaining':20}}]}
    metadata=[{'object_type':'HostSystem','object_key':'b','object_name':'same','collected_at':'2026-10-02'},
              {'object_type':'HostSystem','object_key':'a','object_name':'same','collected_at':'2026-10-01'}]
    rows={row['object_key']:row for row in certificate_details(metadata,assets=assets)}
    assert rows['a']['expiry_date']=='2026-10-11' and rows['b']['expiry_date']=='2026-10-22'
    assert all(row['status']=='资料不足' for row in rows.values())


def test_report_generation_date_does_not_substitute_for_missing_capture_date():
    report=SimpleNamespace(caliber_inputs={},appendix={},report_info=SimpleNamespace(generated_at='2026-11-03'),
        asset_inventory={'details':{'HostSystem':[{'object_key':'host','object_name':'host','properties':{'host_certificate_not_after':'2031-05-25'}}]}})
    assert report_certificate_details(report)[0]['days'] is None
    report.caliber_inputs['captured_at']='2026-10-01'
    assert report_certificate_details(report)[0]['days']==(date(2031,5,25)-date(2026,10,1)).days


@pytest.mark.parametrize('captured_at',['2026-10-01',None])
def test_evaluation_date_never_overrides_or_substitutes_for_capture_date(captured_at):
    item=record(False,10);item.pop('collected_at');item['evaluated_at']='2026-10-02'
    row=certificate_details([item],collected_at=captured_at)[0]
    assert row['expiry_date']==('2026-10-11' if captured_at else '')
    assert row['days']==10


@pytest.mark.parametrize('context_key',['run_timing','run'])
def test_legacy_report_context_preserves_recorded_capture_date_without_mutation(context_key):
    from vstacklens.reports.customer_view import customer_display_facts
    from test_pdf_report import _report
    report,_=_report();report.report_info.generated_at='2099-01-01'
    context={context_key:{'started_at':'2026-09-27T09:00:00+08:00'}}
    before=deepcopy((report.model_dump(),context))
    row=report_certificate_details(report,context)[0]
    assert row['expiry_date']=='2028-02-09' and row['days']==500 and row['status']=='资料不足'
    assert customer_display_facts(report,context)['certificates']['vcenter']['expiry_date']==row['expiry_date']
    assert (report.model_dump(),context)==before


def test_document_rebuilds_when_only_saved_context_capture_date_changes():
    from test_pdf_report import _report
    from vstacklens.reports.document_model import get_document
    report,context=_report();report.caliber_inputs['run_timing']={'started_at':'ignored-legacy-field'}
    before=deepcopy(report.model_dump())
    first=get_document(report,context)
    changed=deepcopy(context);changed['run_timing']['started_at']='2026-09-28T09:00:00+08:00'
    second=get_document(report,changed)
    assert '2028-02-09' in str(first) and '2028-02-10' in str(second)
    assert report.model_dump()==before and context['run_timing']['started_at']=='2026-09-27T09:00:00+08:00'


def test_legacy_html_pdf_and_document_share_certificate_capture_context():
    from test_pdf_report import _report
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.pdf_report import PdfReportEngine
    from vstacklens.reports.document_model import get_document
    report,context=_report();report.report_info.generated_at='2099-01-01'
    html=HtmlReportPackageBuilder()._single_page_payload(report,context)
    pdf=PdfReportEngine()._build_payload(report,context)
    assert html['displayFacts']['certificates']==pdf['display_facts']['certificates']
    assert html['displayFacts']['certificates']['vcenter']['expiry_date']=='2028-02-09'
    table=next(row for row in get_document(report,context)['appendices'] if row['id']=='certificates')
    assert table['rows'][0]['cells'][1]=='2028-02-09'


def test_pdf_keeps_complete_certificate_evidence_after_existing_groups_without_truncation():
    from vstacklens.reports.document_pdf import pdf_payload
    ledger={'kind':'table','id':'certificate-details','role':'certificate-evidence','rows':[
        {'name':f'host-{i}','cells':[f'host-{i}']} for i in range(42)]}
    source={'sections':[{'kind':'environment','groups':[{'id':'security','blocks':[ledger]},
               {'id':'resource-top','blocks':[{'kind':'paragraph','text':'原资源内容'}]}]}]}
    before=deepcopy(source);result=pdf_payload(source)
    assert source==before
    groups=result['sections'][0]['groups']
    assert groups[0]['id']=='resource-top' and groups[-1]['id']=='certificate-evidence'
    assert len(groups[-1]['blocks'][0]['rows'])==42


def test_html_certificate_table_displays_shared_values_and_status():
    from test_report_b1s_html_20261023 import _javascript_view
    rows=certificate_details([record(False,30,status='failed',level='P1'),record(True,91)])
    values={'vcenter':rows[0],'hosts':rows[1:]}
    import json
    visible=_javascript_view({},'elements.summary.innerHTML = renderCertificates('+json.dumps(values,ensure_ascii=False)+')')['summary']['innerHTML']
    for row in rows:
        for key in ('name','expiry_date','status'):
            assert row[key] in visible
        assert str(row['days'])+' 天' in visible
    assert '<th>状态</th>' in visible and '未采集' not in visible


def test_certificate_report_payload_passes_the_real_customer_wording_scan(tmp_path):
    from vstacklens.application.artifact_safety import scan_artifacts
    from vstacklens.db.connection import connect
    from vstacklens.reports.context_builder import ReportContextBuilder
    from vstacklens.reports.report_model import ReportDataFactory
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from test_m1_end_to_end import run_fixture,FIXTURES
    db=tmp_path/'isolated.db'
    run=run_fixture(db,FIXTURES/'inventory_fail.json',tmp_path/'seed.html')
    with connect(db) as conn:
        context=ReportContextBuilder().build(conn,run,include_history=False)
        report=ReportDataFactory().from_context(context)
    html,_=HtmlReportPackageBuilder().render(report,context,tmp_path/'customer')
    assert scan_artifacts([html],customer_copy=True)==[]


def test_card_keeps_six_and_expanded_details_include_all_certificates(desktop):
    create,release,app=desktop;release.set()
    window=create(lambda *_a,**_k:dashboard('global'))
    pump(app,lambda:window._data_refresh_worker is None and window._data_refresh_last is not None)
    items=[]
    for i in range(8):
        item=record(True,days=100+i);item['object_name']=f'host-{i}';item['object_key']=f'key-{i}';items.append(gui_item(item))
    window._check_evidence_items=items;window._populate_check_evidence()
    assert window.dashboard_certificate_list.count()==6
    text=window.dashboard_certificate_detail.toPlainText()
    for i in range(8):assert f'host-{i}' in text and f'{100+i} 天' in text
    assert '未采集' not in text and text.count('状态：正常')==8
    for i in range(6):
        line=window.dashboard_certificate_list.item(i).text()
        assert '到期 2027-' in line and '剩余' in line and '正常' in line
    from vstacklens.desktop.theme import apply_application_theme,COLORS
    for theme in ('dark','light','dark'):
        apply_application_theme(app,theme)
        assert window.dashboard_certificate_list.item(0).foreground().color().name()==COLORS['text'].lower()
    apply_application_theme(app,'light')
