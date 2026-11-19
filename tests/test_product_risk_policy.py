from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from vstacklens.products.avi import CHECK_MATRIX as AVI
from vstacklens.products.nsx import CHECK_MATRIX as NSX
from vstacklens.products.check_policy import assess_check
from vstacklens.products.model import make_check
from vstacklens.products.risk_summary import product_risk_view


NOW = datetime(2026, 11, 6, 1, 0, tzinfo=timezone.utc)


def assessed(cid, values, status='normal', *, complete=True, product=None):
    product = product or ('nsx' if cid.startswith('nsx.') else 'avi')
    definition = next(row for row in (NSX if product == 'nsx' else AVI) if row['id'] == cid.split(':')[0])
    check = make_check(cid, definition['title'], status, values=values, object_id='object-one',
                       object_name='脱敏对象', completeness='complete' if complete else 'partial')
    check['collected_at'] = NOW.isoformat()
    return assess_check(check, definition, {'product': product, 'target_id': 'target-one', 'target_name': '测试环境'})


def grades(check):
    return [finding['level'] for finding in check['risk_assessment']['findings']]


@pytest.mark.parametrize('days,expected', [(-1, 'P1'), (0, 'P1'), (30, 'P1'), (31, 'P2'), (90, 'P2'), (91, None)])
@pytest.mark.parametrize('cid', ['nsx.certificates', 'AVI-A5'])
def test_n01_certificate_thresholds_are_saved_with_the_new_check(cid, days, expected):
    expires = (NOW + timedelta(days=days)).isoformat()
    values = {'certificates': [{'id': 'cert-one', 'expires_at': expires}]} if cid.startswith('nsx') else {'metadata': {'not_after': expires}}
    check = assessed(cid, values)
    assert grades(check) == ([expected] if expected else [])
    assert check['risk_assessment']['policy']['P1_days'] == 30
    assert check['risk_assessment']['evaluated_at'] == NOW.isoformat()


@pytest.mark.parametrize('used,expected', [(79, None), (80, 'P3'), (89.9, 'P3'), (90, 'P2'), (100, 'P2')])
def test_partition_threshold_is_not_a_controller_cpu_threshold(used, expected):
    values = {'nodes': [{'node_id': 'node-one', 'file_systems': [{'mount': '/var', 'used': used, 'total': 100}]}]}
    assert grades(assessed('nsx.resources', values)) == ([expected] if expected else [])
    assert grades(assessed('AVI-A3', {'cpu_percent': 99, 'disk_percent': 100}, 'attention')) == []


@pytest.mark.parametrize('status', ['permission_denied', 'collection_failed', 'unsupported'])
def test_missing_and_permission_errors_never_acquire_a_grade(status):
    assert grades(assessed('nsx.cluster', {'state': 'DOWN'}, status)) == []
    assert assessed('nsx.cluster', {}, status)['risk_assessment']['state'] == 'insufficient'


def test_disabled_objects_and_unclassified_alert_counts_do_not_acquire_grades():
    assert grades(assessed('AVI-C4', {'configuration': {'enabled': False}, 'runtime': {'state': 'OPER_DOWN'}}, 'abnormal')) == []
    assert grades(assessed('nsx.alarms', {'critical': 10}, 'attention')) == []
    assert assessed('nsx.syslog', {})['risk_assessment']['state'] == 'insufficient'


@pytest.mark.parametrize('cid', ['nsx.alarms', 'AVI-A4', 'AVI-A3', 'AVI-A1'])
def test_display_or_native_check_read_failure_is_still_explicit_insufficient_data(cid):
    check = assessed(cid, {}, 'permission_denied', complete=False)
    assert check['risk_assessment']['state'] == 'insufficient' and grades(check) == []


def test_unknown_runtime_and_unconfirmed_service_applicability_are_not_passes():
    check = assessed('AVI-C2', {'runtime': {'state': 'UNRECOGNIZED'}})
    assert check['risk_assessment']['state'] == 'insufficient'
    check = assessed('nsx.services', {'services': [{'runtime_state': 'STOPPED', 'role_applicability': 'requires_role_review'}]}, 'attention')
    assert not grades(check)
    check = assessed('nsx.services', {'services': [{'runtime_state': 'STOPPED', 'role_applicability': 'confirmed_manager_appliance'}]}, 'abnormal')
    assert grades(check) == ['P2']


def test_pool_health_and_partial_se_levels_and_monitor_absence():
    assert grades(assessed('AVI-C5', {'native_counts': {'num_servers_enabled': 3, 'num_servers_up': 0}})) == ['P1']
    assert grades(assessed('AVI-C5', {'native_counts': {'num_servers_enabled': 3, 'num_servers_up': 2}})) == ['P2']
    assert grades(assessed('AVI-C5', {'health_monitors': [], 'health_monitor_binding_observed': True})) == ['P3']
    assert grades(assessed('AVI-C4', {'percent_ses_up': 50})) == ['P2']


def test_known_backup_failure_and_missing_history_are_distinct():
    assert grades(assessed('nsx.backup', {'backup_enabled': False})) == ['P3']
    assert grades(assessed('nsx.backup', {'backup_enabled': True, 'history_data_incomplete': False,
                                        'schedule': {'resource_type': 'IntervalBackupSchedule', 'seconds_between_backups': 3600},
                                        'latest_success': {'end_time': (NOW-timedelta(hours=2, minutes=1)).timestamp()}})) == ['P2']
    assert grades(assessed('AVI-A7', {'automatic_backup_enabled': True, 'last_success': None}, 'insufficient_data')) == []


def test_saved_grades_preserve_each_phenomenon_and_unique_object_counts():
    cluster = assessed('nsx.cluster', {'actual_deployed_count': 1, 'manager_membership_complete': True,
                                       'nodes': [{'id': 'object-one', 'runtime': {'mgmt_cluster_status': {'status': 'DOWN'}}}]},
                       'abnormal')
    dns = assessed('nsx.dns', {'nodes': [{'node_id': 'object-one', 'name_servers': [], 'name_servers_present': True}]})
    module = {'product': 'nsx', 'target_id': 'target-one', 'checks': [cluster, dns]}
    before = deepcopy(module)
    view = product_risk_view([module])
    assert view['counts'] == {'P1': 1, 'P2': 0, 'P3': 1}
    assert view['object_counts'] == {'P1': 1, 'P2': 0, 'P3': 0}
    assert view['affected_total'] == 1
    assert {entry['level']: [fact['check_id'] for fact in entry['facts']] for entry in view['objects']} == {
        'P1': ['nsx.cluster'], 'P3': ['nsx.dns']}
    from vstacklens.desktop.product_evidence import risk_product_checks
    assert {row['risk_level'] for row in risk_product_checks(module)} == {'P1', 'P3'}
    assert module == before
    legacy = deepcopy(module)
    for check in legacy['checks']:
        check.pop('risk_assessment')
    assert product_risk_view([legacy])['problem_count'] == 0
    assert product_risk_view([legacy])['limitations']


def test_missing_configuration_fields_do_not_become_false_configuration_findings():
    assert grades(assessed('nsx.dns', {'nodes': [{'name_servers': []}]})) == []
    assert grades(assessed('nsx.ntp', {'nodes': [{'servers': [], 'servers_present': False}]})) == []
    assert grades(assessed('AVI-A8', {'configuration': [{'dns_servers': [], 'ntp_servers': []}]})) == []
    assert grades(assessed('AVI-A7', {'automatic_backup_enabled': False, 'backup_configuration_verified': False}, 'insufficient_data')) == []
    assert grades(assessed('AVI-C5', {'health_monitors': [], 'health_monitor_binding_observed': False})) == []
    known = assessed('AVI-A8', {'configuration': [{'dns_servers': [], 'dns_servers_present': True,
                                                 'ntp_servers': [], 'ntp_servers_present': True}]})
    assert grades(known) == ['P3']
    assert 'DNS' in known['risk_assessment']['findings'][0]['fact'] and 'NTP' in known['risk_assessment']['findings'][0]['fact']


def test_invalid_management_scope_never_acquires_a_risk_grade_or_crashes_the_risk_reader():
    from vstacklens.products.management_scope import mark_management_scope
    module = {'product': 'nsx', 'target_id': 'one', 'checks': [assessed('nsx.hosts', {'host_transport_nodes': [{'id': 'host', 'runtime': {'status': 'DOWN'}}]})]}
    mark_management_scope(module)
    view = product_risk_view([module])
    assert view['problem_count'] == 0 and view['limitations'] and view['checks']['insufficient'] == 1


def test_partial_backup_history_does_not_claim_the_latest_backup_failed_or_is_too_old():
    value = {'backup_enabled': True, 'history_data_incomplete': True,
             'latest_success': {'end_time': (NOW-timedelta(days=8)).timestamp()},
             'latest_failure': {'end_time': (NOW-timedelta(days=2)).timestamp()}}
    assert grades(assessed('nsx.backup', value, 'insufficient_data', complete=False)) == []
    value['native_overall_backup_status'] = 'FAILED'
    assert grades(assessed('nsx.backup', value, 'abnormal', complete=False)) == ['P2']


def test_another_backup_component_cannot_mask_an_applicable_components_old_or_failed_record():
    value = {'backup_enabled': True, 'history_data_incomplete': False,
             'schedule': {'resource_type': 'IntervalBackupSchedule', 'seconds_between_backups': 86400},
             'component_applicability': {'cluster_backup_statuses': {'state': 'applicable'},
                                         'node_backup_statuses': {'state': 'unknown'}},
             'latest_by_component': {'cluster_backup_statuses': {'success': True, 'end_time': (NOW-timedelta(days=8)).timestamp()}},
             'latest_success': {'end_time': NOW.timestamp(), 'component': 'node_backup_statuses'}}
    assert grades(assessed('nsx.backup', value)) == ['P2']
    value['latest_by_component']['cluster_backup_statuses']['success'] = False
    assert grades(assessed('nsx.backup', value)) == ['P2']


def test_unknown_edge_members_and_bgp_are_not_confirmed_failures_or_confirmed_passes():
    cluster = {'id': 'cluster-one', 'members': [{'transport_node_id': 'edge-one'}, {'transport_node_id': 'edge-two'}],
               'member_status': [{'transport_node_id': 'edge-one', 'status': 'UP'}, {'transport_node_id': 'edge-two', 'status': 'UNKNOWN'}]}
    assert grades(assessed('nsx.edge', {'clusters': [cluster]}, 'insufficient_data')) == []
    cluster['member_status'][1]['status'] = 'DOWN'
    assert grades(assessed('nsx.edge', {'clusters': [cluster]})) == ['P2']
    gateway = {'id': 'gateway-one', 'locales': [{'bgp_status': [{'connection_status': 'UNKNOWN'}]}]}
    check = assessed('nsx.gateways', {'gateways': [gateway]}, 'insufficient_data')
    assert grades(check) == [] and check['risk_assessment']['state'] == 'insufficient'
    gateway['locales'][0]['bgp_status'][0]['connection_status'] = 'ESTABLISHED'
    normal_part = assessed('nsx.gateways', {'gateways': [gateway]})['risk_assessment']
    assert normal_part['state'] == 'passed' and normal_part['limitations']


def test_tls_empty_versions_are_unknown_and_explicit_weak_versions_are_graded():
    assert assessed('AVI-C8', {'profiles': [{'accepted_versions': None}]})['risk_assessment']['state'] == 'insufficient'
    assert grades(assessed('AVI-C8', {'profiles': [{'accepted_versions': [{'type': 'SSL_VERSION_TLS1_1'}]}]})) == ['P3']


def test_actual_avi_projection_preserves_the_bound_tls_version_list_and_ignores_disabled_services():
    from test_product_avi import business_data, run
    data = business_data()
    data['ssl_profiles'] = [{'uuid': 'tls-1', 'name': '离线TLS', 'accepted_versions': [{'type': 'SSL_VERSION_TLS1_1'}]}]
    module, _ = run(data)
    check = next(c for c in module['checks'] if c['check_id'] == 'AVI-C8')
    assert check['values']['profiles'][0]['accepted_versions'] == [{'type': 'SSL_VERSION_TLS1_1'}]
    assert grades(check) == ['P3']
    data['virtual_services'][0]['enabled'] = False
    module, _ = run(data)
    check = next(c for c in module['checks'] if c['check_id'] == 'AVI-C8')
    assert grades(check) == []
