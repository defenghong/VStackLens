"""Inspection scenario follows all known hosts rather than a fixed report caption."""
from vstacklens.upgrade_compat.prerequisites import release_key


def assessment_scenario(hosts, target, *, target_build=None):
    hosts = list(hosts)
    destination = release_key(target)
    states = []
    for host in hosts:
        context = host.get('host_context') or {}
        version = context.get('esxi_version')
        key = release_key(version)
        known = key is not None
        on_target = bool(key and destination and key == destination)
        if on_target and target_build:
            try:
                on_target = int(context['esxi_build']) >= int(target_build)
            except (KeyError, ValueError, TypeError):
                known, on_target = False, False
        states.append({'host': host.get('host'), 'known': known, 'on_target': on_target})
    known = sum(row['known'] for row in states)
    on_target = sum(row['on_target'] for row in states)
    if not hosts or destination is None or not known:
        scenario, label = 'unknown', '升级评估资料不足'
    elif on_target == len(hosts):
        scenario, label = 'post', '升级后复核'
    else:
        scenario, label = 'pre', '升级前评估'
    return {'scenario': scenario, 'label': label, 'hosts': states, 'known': known, 'on_target': on_target,
            'total': len(hosts), 'missing': len(hosts) - known}
