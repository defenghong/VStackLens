"""Product-owned resource settings are inapplicable, without losing inventory."""
from copy import deepcopy
from types import SimpleNamespace

import pytest

from vstacklens.core.context import RunContext
from vstacklens.inventory.canonical_models import CanonicalInventory, CanonicalObject
from vstacklens.inventory.vm_roles import avi_service_engine_evidence, capture_vm_identity
from vstacklens.reports.customer_caliber import approved_result_projection
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator
from vstacklens.resources import bundled_builtin_rulepack_path


@pytest.fixture(scope='module')
def rules():
    return [SchemaValidator().validate_rule(row)
            for row in RulePackLoader().load_raw(bundled_builtin_rulepack_path())
            if row['rule_id'] in {'VSL-VM-010', 'VSL-VM-011', 'VSL-VM-012'}]


@pytest.mark.parametrize('name,props', [
    ('vCLS-1', {'is_system_vm': True}),
    ('Avi-se-example', {}),
    ('renamed-engine', {'vm_identity': {'managed_by_extension': 'com.avi', 'managed_by_type': 'ServiceEngine'}}),
    ('NSX-manager', {}),
    ('renamed-manager', {'product_role': 'nsx_manager'}),
])
def test_formal_executor_exempts_reservations_and_limits_only(tmp_path, rules, name, props):
    target = CanonicalObject(object_type='VirtualMachine', object_key='vm-1', object_name=name, object_path=name,
                             properties={'is_template': False, 'vm_reservation_too_high': True,
                                         'vm_resource_limit_present': True, 'vcpu_count': 20, **props})
    inventory = CanonicalInventory(objects=[target])
    before = inventory.model_dump()
    result = RuleExecutor().execute(RunContext('r', 'c', 's', 'v', tmp_path / 'unused.db'), inventory, rules)
    resources = [row for row in result if row['rule_id'] != 'VSL-VM-012']
    assert len(resources) == 2
    assert all(row['result_status'] == 'not_applicable' and row['risk_level'] is None for row in resources)
    assert all(row['evidence']['applicability']['policy'] == 'product-resource-applicability/1' for row in resources)
    assert next(row for row in result if row['rule_id'] == 'VSL-VM-012')['result_status'] == 'failed'
    assert inventory.model_dump() == before


@pytest.mark.parametrize('props', [
    {'product_role': 'business_application'},
    {'vm_identity': {'managed_by_extension': 'other.vendor', 'managed_by_type': 'business'}},
    {'vm_identity': {'vapp_products': [{'name': 'Unrelated product', 'vendor': 'Other'}]}},
])
def test_known_ownership_prevents_name_fallback(props):
    assert avi_service_engine_evidence('Avi-se-business', props) is None


def test_capture_keeps_only_ownership_hints_and_never_annotation_secrets():
    vm = SimpleNamespace(config=SimpleNamespace(
        managedBy=SimpleNamespace(extensionKey='com.avi', type='ServiceEngine'),
        vAppConfig=SimpleNamespace(product=[SimpleNamespace(name='Avi Service Engine', vendor='VMware')]),
        annotation='Avi Service Engine; password=DO_NOT_PERSIST_THIS'))
    identity = capture_vm_identity(vm)
    assert identity['annotation_role'] == 'avi_service_engine'
    assert identity['vapp_products'][0]['name'] == 'Avi Service Engine'
    assert 'DO_NOT_PERSIST_THIS' not in str(identity)


def test_duplicate_object_ids_do_not_spread_a_product_role_to_other_records(tmp_path, rules):
    protected = CanonicalObject(object_type='VirtualMachine', object_key='same-id', object_name='vCLS-system',
                                object_path='system', properties={'is_template': False, 'is_system_vm': True,
                                'vm_reservation_too_high': True, 'vm_resource_limit_present': True})
    business = protected.model_copy(deep=True)
    business.object_name = 'business-vm'
    business.properties['is_system_vm'] = False
    result = RuleExecutor().execute(RunContext('r', 'c', 's', 'v', tmp_path / 'unused.db'),
                                     CanonicalInventory(objects=[protected, business]),
                                     [rule for rule in rules if rule.rule_id != 'VSL-VM-012'])
    assert len(result) == 4 and all(row['result_status'] == 'failed' for row in result)


def projection_report():
    def record(rule, key, kind='VirtualMachine'):
        return {'run_id': 'r', 'vcenter_id': 'v', 'object_type': kind, 'object_key': key,
                'rule_id': rule, 'result_status': 'failed', 'risk_level': 'P3'}
    assets = []
    records = [record('VC-scope', 'uuid', 'vCenter')]
    for key, name, props in [('system', 'vCLS-1', {'is_system_vm': True}), ('avi', 'Avi-se-1', {}),
                             ('nsx', 'NSX-manager', {}), ('business', 'alan-dev01', {})]:
        assets.append({'object_type': 'VirtualMachine', 'object_key': key, 'object_name': name,
                       'properties': {'sdk_property_observations': {'run_id': 'r', 'vcenter_instance_uuid': 'uuid'}, **props}})
        records.extend([record('VSL-VM-010', key), record('VSL-VM-011', key), record('VSL-VM-012', key)])
    return SimpleNamespace(report_info=SimpleNamespace(run_id='r'), caliber_inputs={'object_results': records},
                           findings=[], asset_inventory={'details': {'VirtualMachine': assets}}, appendix={})


def test_historical_projection_retains_raw_conclusions_and_asset_membership():
    report = projection_report()
    before = deepcopy(report.__dict__)
    projected = approved_result_projection(report)
    assert len(projected['changes']) == 6
    assert all(change['reason_code'] == 'PRODUCT_DEFINED_RESOURCE_NOT_APPLICABLE' for change in projected['changes'])
    assert all(row['result_status'] == 'failed' for row in projected['object_results']
               if row['object_key'] == 'business' or row['rule_id'] == 'VSL-VM-012')
    assert report.__dict__ == before


@pytest.mark.parametrize('change', ['run', 'uuid', 'duplicate'])
def test_historical_scope_mismatch_does_not_exempt_a_different_asset(change):
    report = projection_report()
    asset = report.asset_inventory['details']['VirtualMachine'][1]
    if change == 'duplicate':
        report.asset_inventory['details']['VirtualMachine'].append(deepcopy(asset))
    else:
        observations = asset['properties']['sdk_property_observations']
        observations['run_id' if change == 'run' else 'vcenter_instance_uuid'] = 'other'
    projected = approved_result_projection(report)
    assert not any(row['object_key'] == 'avi' for row in projected['changes'])


def test_ownership_change_changes_projection_fingerprint():
    report = projection_report()
    before = approved_result_projection(report)
    report.asset_inventory['details']['VirtualMachine'][1]['properties']['product_role'] = 'business'
    after = approved_result_projection(report)
    assert before['source']['fingerprint'] != after['source']['fingerprint']
    assert len(after['changes']) == len(before['changes']) - 2


def test_composite_delivery_keeps_the_original_run_boundary_and_resource_projection():
    from vstacklens.products.reporting import build_integrated_report
    from vstacklens.reports.report_model import ReportData
    from test_product_reports import target
    plain = projection_report()
    original = ReportData.model_validate({
        'report_info': {'report_id': 'saved', 'run_id': 'r', 'generated_at': '2026-11-01T00:00:00Z'},
        'customer_info': {'customer_name': 'offline', 'site_name': 'offline', 'vcenter': 'vc.test'},
        'environment_summary': {'scope_statement': 'offline', 'checked_object_total': 4},
        'health_score': {'score': 80, 'grade': '关注', 'explanation': 'saved'}, 'risk_summary': {},
        'caliber_inputs': plain.caliber_inputs, 'asset_inventory': {'total': 4, **plain.asset_inventory},
    })
    combined = build_integrated_report('delivery-new', [target('vcenter', 'v')], [], '离线综合', legacy_report=original)
    before = deepcopy(original.model_dump())
    projection = approved_result_projection(combined)
    assert projection['source']['run_id'] == 'r' and len(projection['changes']) == 6
    assert combined.report_info.run_id == 'delivery-new' and original.model_dump() == before
    combined.caliber_inputs['object_results'][0]['object_key'] = 'another-vcenter'
    assert approved_result_projection(combined)['changes'] == []
