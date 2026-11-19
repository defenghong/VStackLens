import pytest

from test_product_nsx import FakeTransport, check, run
from test_product_risk_policy import assessed
from vstacklens.products.transport import CollectionError


def test_complete_empty_gateway_lists_are_not_applicable_not_passed():
    module, fake = run()
    result = check(module, 'gateways')
    assert {'t0', 't1'} <= {key for key, _, _ in fake.calls}
    assert result['values']['gateway_inventory_complete'] is True
    assert result['risk_assessment']['state'] == 'not_in_scope'
    assert result['risk_assessment']['applicability_note'] == '不涉及（未部署网关）'
    assert result['risk_assessment']['findings'] == []


@pytest.mark.parametrize('kind,status', [('permission', 'permission_denied'), ('transport', 'collection_failed')])
def test_failed_gateway_discovery_does_not_claim_no_deployment(kind, status):
    module, _ = run(FakeTransport(failures={'t0': CollectionError(kind, 'offline failure'),
                                          't1': CollectionError(kind, 'offline failure')}))
    result = check(module, 'gateways')
    assert result['status'] == status
    assert result['values']['gateway_inventory_complete'] is False
    assert result['risk_assessment']['state'] == 'insufficient'
    assert 'applicability_note' not in result['risk_assessment']


def test_incomplete_or_unverified_empty_lists_cannot_prove_absence():
    for value in ({'gateways': []}, {'gateways': [], 'gateway_inventory_complete': False}):
        assert assessed('nsx.gateways', value, 'not_deployed')['risk_assessment']['state'] == 'insufficient'


def test_known_missing_standby_keeps_the_existing_p3_rule():
    result = assessed('nsx.gateways', {'gateways': [{'id': 'gateway-1', 'standby_available': False}]})
    finding, = result['risk_assessment']['findings']
    assert finding['level'] == 'P3' and '没有备用成员' in finding['fact']
