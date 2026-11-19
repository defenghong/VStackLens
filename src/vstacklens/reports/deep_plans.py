"""Report-only action definitions; they do not change findings or rule grades."""
from copy import deepcopy


# The accepted engine has no structured change plan. Current and historical
# findings therefore default to unknown; trend observation itself is read-only.
DEFAULT_PLANS = {
    'current': {'window': None, 'business': 'unknown', 'reboot_required': None, 'shutdown_required': None},
    'history': {'window': None, 'business': 'unknown', 'reboot_required': None, 'shutdown_required': None},
    'trend': {'window': 0, 'business': 'none', 'reboot_required': False, 'shutdown_required': False},
}


def presentation_plan(finding, layer, definitions=None):
    definitions = definitions or {}
    supplied = definitions.get(finding.finding_id) or definitions.get(finding.rule_id)
    plan = deepcopy(supplied if isinstance(supplied, dict) else DEFAULT_PLANS[layer])
    plan['source'] = 'supplied_definition' if supplied else 'report_default'
    window = plan.get('window')
    if isinstance(window, bool) or not isinstance(window, int) or window < 0:
        plan['window'] = None
    for flag in ('reboot_required', 'shutdown_required'):
        value = plan.get(flag)
        plan[flag] = value if value is None or isinstance(value, bool) else None
    if plan.get('window') == 0 and (plan['reboot_required'] or plan['shutdown_required']):
        plan['window'] = None
    if plan.get('business') not in {'none', 'brief', 'affects', 'unknown'}:
        plan['business'] = 'unknown'
    labels = []
    for flag, name in [('reboot_required', '重启'), ('shutdown_required', '关机')]:
        if supplied and plan[flag] is not None:
            labels.append(name + ('：需要' if plan[flag] else '：不需要'))
    plan['note'] = '；'.join(labels)
    return plan


def maintenance_summary(findings, data_state):
    handling = [finding for finding in findings if finding['layer'] != 'trend']
    independent, shared, unknown = 0, {}, 0
    for finding in handling:
        plan = finding.get('plan') or {}
        count = plan.get('window')
        if count is None:
            unknown += 1
            continue
        if not count:
            continue
        known_no_reboot = plan.get('reboot_required') is False and plan.get('shutdown_required') is False
        merge = (known_no_reboot and plan.get('mergeable') is True and plan.get('window_key') and plan.get('basis'))
        if merge:
            key = str(plan['window_key'])
            shared[key] = max(count, shared.get(key, 0))
        else:
            independent += count
    known = independent + sum(shared.values())
    supplied = any((finding.get('plan') or {}).get('source') == 'supplied_definition' for finding in handling)
    known_value = bool(known) or (supplied and unknown == 0)
    value = (f'已记录 {known} 次' if unknown else f'{known} 次') if known_value else ''
    return {'value': value, 'detail': '', 'known': known_value}, {
        'known_windows': known, 'unknown_findings': unknown,
        'independent_windows': independent, 'shared_groups': len(shared)}
