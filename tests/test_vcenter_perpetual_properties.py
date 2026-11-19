from copy import deepcopy
from types import SimpleNamespace as NS

import pytest

from test_license_assignment_final import NOW, assignment, content, license
from vstacklens.collection.license_state import fields, query_entity_license, verified_state
from vstacklens.reports.license_evidence import license_row


def query(info):
    return query_entity_license(content([assignment(info, 'vc-A')]), 'vc-A', 'vCenter', 'vc-A', now=NOW)


def paid(extra=()):
    return license(product='VMware VirtualCenter Server', edition='vc.standard.instance', extra=extra)


def test_complete_paid_vcenter_properties_without_expiry_prove_perpetual_and_hide_key():
    state = query(paid())
    assert state['expiration_state'] == 'perpetual' and state['is_evaluation'] is False
    assert state['property_capture'] == {'status': 'success', 'complete': True, 'keys': ['productname', 'productversion']}
    assert 'SYN-DO-NOT-EXPORT-KEY' not in str(state)
    row = license_row(fields(state), object_key='vc-A', result_status='passed')
    assert row['expiry_date'] == '永久授权' and row['status'] == '正常'


@pytest.mark.parametrize('key', ['expirationHours', 'expirationDate', 'expiryDate', 'expires', 'licenseExpiration'])
def test_any_expiry_related_property_prevents_inference_from_absence(key):
    state = query(paid([NS(key=key, value=None)]))
    assert state['expiration_state'] != 'perpetual'


def test_missing_property_list_and_evaluation_never_prove_perpetual():
    missing = paid()
    missing.properties = None
    data = content([assignment(missing, 'vc-A', properties=[NS(key='ProductName', value='VMware VirtualCenter Server')])])
    state = query_entity_license(data, 'vc-A', 'vCenter', 'vc-A', now=NOW)
    assert state['expiration_state'] != 'perpetual' and state['property_capture']['complete'] is False
    evaluation = paid()
    evaluation.editionKey = 'vcEval'
    assert query(evaluation)['expiration_state'] != 'perpetual'


def test_unset_sdk_default_array_is_not_a_complete_license_property_list():
    from pyVmomi import vim
    info = vim.LicenseManager.LicenseInfo(name='vCenter Standard', editionKey='vc.standard.instance')
    assert info.properties == []
    assigned = assignment(info, 'vc-A', properties=[NS(key='ProductName', value='VMware VirtualCenter Server')])
    state = query_entity_license(content([assigned]), 'vc-A', 'vCenter', 'vc-A', now=NOW)
    assert state['assigned'] is True and state['property_capture']['complete'] is False
    assert state['expiration_state'] == 'unknown'


@pytest.mark.parametrize('tamper', ['capture', 'evaluation', 'kind', 'expiry', 'status', 'empty', 'blank'])
def test_saved_perpetual_requires_full_proof_not_a_scalar_or_unbound_hint(tamper):
    state = query(paid())
    original = deepcopy(state)
    if tamper == 'capture':
        state.pop('property_capture')
    elif tamper == 'evaluation':
        state['is_evaluation'] = True
    elif tamper == 'kind':
        state['object_type'] = 'HostSystem'
    elif tamper == 'expiry':
        state['property_capture']['keys'].append('expirationhours')
    elif tamper in {'empty', 'blank'}:
        state['property_capture']['keys'] = [] if tamper == 'empty' else ['']
        state['perpetual_evidence'][0]['keys'] = list(state['property_capture']['keys'])
    else:
        state['query_status'] = 'partial'
    assert verified_state(fields(state), object_key='vc-A')['expiration_state'] == 'unknown'
    assert original['expiration_state'] == 'perpetual'


def test_historical_unknown_without_original_keys_is_preserved():
    state = query(paid())
    state.update(expiration_state='unknown', days_remaining=None, perpetual_evidence=[])
    state.pop('property_capture')
    before = deepcopy(state)
    assert license_row(fields(state), object_key='vc-A')['status'] == '资料不足'
    assert state == before


def test_html_summary_uses_its_own_advice_and_cluster_object_identity():
    from test_report_b1s_html_20261023 import _javascript_view
    payload = {'environment': {'clusters': [{'name': 'Infra_Org'}]}, 'problems': [
        {'title': 'HA 接入控制未启用', 'level': 'P2', 'current': '一个集群未启用接入控制。',
         'remediation': '评估预留容量后启用 HA 接入控制。再核对故障切换容量。',
         'objects': [{'object_type': 'ClusterComputeResource', 'name': 'Infra_Org', 'location': ''}]}]}
    html = _javascript_view(payload, 'renderProblems()')['issues']['innerHTML']
    assert 'Infra_Org' in html and '评估预留容量后启用 HA 接入控制' in html
    assert '见对应问题的处理建议' not in html


def test_html_license_has_its_own_heading_even_without_certificates():
    import json
    from test_report_b1s_html_20261023 import _javascript_view
    from vstacklens.reports.license_evidence import LICENSE_COLUMNS
    data = {'license_table': {'columns': LICENSE_COLUMNS, 'rows': [['vCenter', 'Standard', '8.0', '永久', '正常']]}, 'hosts': []}
    html = _javascript_view({}, 'elements.summary.innerHTML=renderCertificates(' + json.dumps(data) + ')')['summary']['innerHTML']
    assert '<h3>授权</h3>' in html
    assert '永久' in html and '授权名称' in html and '<h3>证书</h3>' not in html


def test_pdf_license_summary_keeps_the_standalone_license_group():
    from vstacklens.reports.document_pdf import pdf_payload
    from test_w5_pdf_license_summary import table
    document = {'sections': [{'kind': 'environment', 'groups': [
        {'id': 'licenses', 'title': '授权', 'blocks': [table(['正常'])]}]}]}
    converted = pdf_payload(document)
    group, = converted['sections'][0]['groups']
    assert group['title'] == '授权' and '永久授权' in group['blocks'][0]['text']


def test_composite_pdf_has_a_separate_license_table(tmp_path, monkeypatch):
    import pymupdf
    from vstacklens.reports.pdf_report import PdfReportEngine
    from test_integrated_product_wording import report_for_wording
    report = report_for_wording()
    engine = PdfReportEngine()
    payload = engine._build_payload(report, {})
    from vstacklens.reports.license_evidence import LICENSE_COLUMNS
    payload['certificates']['license_table'] = {'columns': LICENSE_COLUMNS, 'rows': [['vCenter', 'vCenter Standard', '8.0', '永久', '正常']]}
    monkeypatch.setattr(engine, '_build_payload', lambda *args: payload)
    path = engine.render(report, tmp_path / 'license.pdf')
    with pymupdf.open(path) as document:
        text = '\n'.join(page.get_text() for page in document)
    assert all(value in text for value in ('授权 明细', '授权名称', '到期日', 'vCenter Standard', '永久'))
