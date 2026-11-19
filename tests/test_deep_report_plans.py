from copy import deepcopy

from test_deep_report_view import real_log_analysis
from vstacklens.reports.deep_view import build_deep_view


def two_findings():
    dataset, analysis = real_log_analysis()
    source = analysis.report.findings[0]
    analysis.report.findings = [source.model_copy(update={'finding_id': 'first'}), source.model_copy(update={'finding_id': 'second'})]
    return dataset, analysis


def test_d06_independent_required_reboots_are_never_merged_even_with_the_same_window_key():
    dataset, analysis = two_findings()
    plan = {'window': 1, 'reboot_required': True, 'shutdown_required': False, 'business': 'brief',
            'window_key': 'shared-time', 'mergeable': True, 'basis': '原动作各自要求重启'}
    definitions = {'first': plan, 'second': plan}
    original = deepcopy(definitions)
    view = build_deep_view(analysis, dataset, plans=definitions)
    assert view['statistics']['maintenance']['known_windows'] == 2
    assert view['summary']['maintenance']['value'] == '2 次'
    assert definitions == original and all(finding.display_priority == 'P2' for finding in analysis.report.findings)


def test_explicit_shareable_actions_merge_only_with_a_supporting_basis():
    dataset, analysis = two_findings()
    plan = {'window': 1, 'reboot_required': False, 'shutdown_required': False, 'business': 'none',
            'window_key': 'same-change', 'mergeable': True, 'basis': '同一已核实维护操作'}
    view = build_deep_view(analysis, dataset, plans={'first': plan, 'second': plan})
    assert view['statistics']['maintenance']['known_windows'] == 1
    assert view['statistics']['maintenance']['shared_groups'] == 1
    plan['basis'] = ''
    assert build_deep_view(analysis, dataset, plans={'first': plan, 'second': plan})['statistics']['maintenance']['known_windows'] == 2
    plan['basis'] = '只确认同一时间，重启需求未确认'
    plan.pop('reboot_required')
    assert build_deep_view(analysis, dataset, plans={'first': plan, 'second': plan})['statistics']['maintenance']['known_windows'] == 2


def test_unknown_plan_is_not_zero_and_is_frozen_in_the_saved_view():
    dataset, analysis = two_findings()
    plan = {'window': 1, 'reboot_required': True, 'shutdown_required': False, 'business': 'brief'}
    view = build_deep_view(analysis, dataset, plans={'first': plan})
    assert view['summary']['maintenance']['value'] == '已记录 1 次'
    assert view['statistics']['maintenance']['unknown_findings'] == 1
    assert view['findings'][1]['plan']['source'] == 'report_default'
    assert view['findings'][1]['plan']['reboot_required'] is None


def test_conflicting_zero_and_reboot_definition_stays_unconfirmed():
    dataset, analysis = two_findings()
    view = build_deep_view(analysis, dataset, plans={'first': {'window': 0, 'reboot_required': True}})
    assert view['summary']['maintenance']['value'] == '' and not view['summary']['maintenance']['known']
    assert view['statistics']['maintenance']['unknown_findings'] == 2
