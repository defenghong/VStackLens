from copy import deepcopy

import pytest

from vstacklens.products.reporting import _certificate_rows
from vstacklens.products.nsx import CHECK_MATRIX
from test_product_risk_policy import assessed


@pytest.mark.parametrize('product', ['nsx', 'avi'])
def test_certificate_customer_rows_show_expiry_date_without_epoch_start(product):
    value = {'name': 'System-Default-Secure-Channel-Cert', 'valid_from': '1970-01-01T00:00:00Z',
             'expires_at': '2036-09-20T00:00:00Z'}
    check = {'check_id': 'nsx.certificates' if product == 'nsx' else 'AVI-A5:certificate-1',
             'status': 'normal', 'values': {'certificates': [value]} if product == 'nsx' else value}
    module = {'product': product, 'target_id': 'target-1', 'checks': [check]}
    before = deepcopy(module)
    rows, _ = _certificate_rows(module, {('target-1', 'check', 0): 'E-1'})
    assert rows[0][2] == '2036-09-20'
    assert '1970' not in str(rows) and ' 至 ' not in str(rows)
    assert module == before


def test_declared_nsx_basis_matches_saved_threshold_policy():
    definition = next(row for row in CHECK_MATRIX if row['id'] == 'nsx.certificates')
    assert '30' in definition['judgement_basis'] and '90' in definition['judgement_basis']
    check = assessed('nsx.certificates', {'certificates': [{'expires_at': '2026-12-01T00:00:00Z'}]})
    assert check['risk_assessment']['policy']['P1_days'] == 30
    assert check['risk_assessment']['findings'][0]['level'] == 'P1'


def test_invalid_expiry_is_not_displayed_as_a_raw_timestamp():
    module = {'target_id': 'one', 'checks': [{'check_id': 'nsx.certificates', 'status': 'insufficient_data',
              'values': {'certificates': [{'expires_at': 'unparseable'}]}}]}
    rows, _ = _certificate_rows(module, {('one', 'check', 0): 'E-1'})
    assert rows[0][2] == '未采集'


@pytest.mark.parametrize('days,level', [(15, 'P1'), (60, 'P2')])
def test_near_expiry_uses_saved_per_certificate_grade_without_marking_other_certificates(days, level):
    from datetime import timedelta
    from test_product_risk_policy import NOW
    values = {'certificates': [
        {'certificate_sha256': 'a' * 64, 'name': 'near-certificate', 'expires_at': (NOW + timedelta(days=days)).isoformat()},
        {'certificate_sha256': 'b' * 64, 'name': 'far-certificate', 'expires_at': (NOW + timedelta(days=365)).isoformat()}]}
    check = assessed('nsx.certificates', values, status='normal')
    module = {'target_id': 'one', 'checks': [check]}
    before = deepcopy(module)
    rows, _ = _certificate_rows(module, {('one', 'check', 0): 'E-1'})
    assert rows[0][3] == level + ' · 需处理' and rows[1][3] == '正常'
    assert module == before
