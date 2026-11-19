import pytest

from vstacklens.upgrade_compat.prerequisites import (
    cpu_prerequisite, load_table, release_key, upgrade_path, vcenter_prerequisite,
)


def test_official_tables_are_registered_with_sources_dates_and_no_example_claim():
    cpu, paths = load_table('cpu_support.json'), load_table('upgrade_paths.json')
    assert cpu['example'] is paths['example'] is False
    assert len(cpu['series']) == 99
    assert all(row['url'].startswith('https://') for row in cpu['sources'] + paths['sources'])


@pytest.mark.parametrize('cpu', ['Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz', 'Intel Xeon Gold 5218',
                                 'Intel Xeon Gold 6226R', 'Intel Xeon Gold 6246R', 'Intel Xeon Gold 6346'])
def test_sample_cpu_families_are_supported_for_target_eight_update_three(cpu):
    row = cpu_prerequisite(cpu, 'ESXi 8.0 U3')
    assert row['status'] == 'ok' and row['level'] is None


def test_skylake_nine_extension_and_unknown_cpu_do_not_become_unsupported():
    assert cpu_prerequisite('Intel Xeon Gold 6130', 'ESXi 9.0')['status'] == 'deprecated'
    assert cpu_prerequisite('Intel Xeon Gold 5218', 'ESXi 9.1')['level'] == 'P2'
    unknown = cpu_prerequisite('Unknown CPU 9999', 'ESXi 8.0 U3')
    assert unknown['status'] == 'nodata' and unknown['level'] is None
    assert cpu_prerequisite('Intel Xeon E5-2690 v4', 'ESXi 9.0')['level'] == 'P1'
    assert cpu_prerequisite('Intel Xeon E5-2690 v4', 'ESXi 8.0 U3')['status'] == 'ok'


def test_vcenter_prerequisite_uses_known_versions_only():
    assert release_key('ESXi 8.0 U3') == release_key('8.0.3.00400') == (8, 0, 3)
    assert vcenter_prerequisite('7.0.3', 'ESXi 8.0 U3')['level'] == 'P1'
    assert vcenter_prerequisite(None, 'ESXi 8.0 U3')['status'] == 'nodata'


def test_bounded_upgrade_paths_do_not_infer_support_from_version_order():
    assert upgrade_path('8.0.3', 'ESXi 8.0 U3')['status'] == 'on_target'
    two = upgrade_path('6.5.0', 'ESXi 8.0 U1', current_build=19092475, target_build=21495797)
    assert two['status'] == 'two_step' and two['level'] == 'P1' and '7.0 U3m' in two['via']
    direct = upgrade_path('7.0.3', 'ESXi 8.0 U3', current_build=24784741, target_build=24859861)
    assert direct['status'] == 'direct'
    unknown = upgrade_path('7.0.3', 'ESXi 8.0 U3', current_build=24784741)
    assert unknown['status'] == 'nodata' and unknown['level'] is None
    blocked = upgrade_path('8.0.3', 'ESXi 9.0.2.0', current_build=25205845, target_build=25148076)
    assert blocked['status'] == 'blocked' and blocked['level'] == 'P1' and 'via' not in blocked
