"""Read saved product judgments without re-evaluating historical observations."""
from __future__ import annotations

from collections import Counter
from copy import deepcopy

from .cluster_merge import cluster_identity
from .management_scope import scoped_checks


LEVELS = ('P1', 'P2', 'P3')


def product_risk_view(modules):
    objects, limitations, checks, raw_results = {}, [], Counter(), 0
    cluster_facts, checked_by = set(), {}
    for module in modules:
        if module.get('product') not in {'nsx', 'avi'}:
            continue
        try:
            checked = scoped_checks(module)
        except ValueError:
            limitations.append('产品检查范围校验失败，本目标结果不参与分级汇总，需查看原始诊断。')
            checks['insufficient'] += 1
            continue
        scope = cluster_identity(module)
        for check in checked:
            saved = check.get('risk_assessment')
            state = saved.get('state', 'insufficient') if saved else 'legacy'
            check_key = (scope, check['check_id'], check.get('object_id'), state)
            if not scope or checked_by.setdefault(check_key, module['target_id']) == module['target_id']:
                checks[state] += 1
            if not saved:
                limitations.append('历史产品检查未保存当次分级证据，保留原始状态，不按当前规则补定等级。')
                continue
            if state != 'problem':
                continue
            for finding in saved.get('findings', []):
                if finding.get('level') not in LEVELS:
                    continue
                object_id = finding.get('object_id')
                if scope and object_id == module['target_id']:
                    object_id = scope[2]
                key = (*scope, object_id) if scope and object_id else (
                    module['product'], module['target_id'], object_id or finding['object_name'])
                if scope and object_id:
                    fact_key = (key, check['check_id'], finding['level'], finding['fact'])
                    if fact_key in cluster_facts:
                        continue
                    cluster_facts.add(fact_key)
                raw_results += 1
                fact = {**deepcopy(finding), 'check_id': check['check_id'], 'policy': deepcopy(saved['policy']),
                        'evaluated_at': saved.get('evaluated_at'), 'aggregation': saved.get('aggregation'), 'source_check': deepcopy(check),
                        'product': module['product'], 'target_id': module['target_id'], 'target_name': module.get('target_name')}
                if key not in objects:
                    objects[key] = {**fact, 'facts': [fact]}
                else:
                    old = objects[key]
                    facts = [*old['facts'], fact]
                    if fact['level'] < old['level']:
                        objects[key] = {**fact, 'facts': facts}
                    else:
                        old['facts'] = facts
    groups = {}
    for item in objects.values():
        facts = item['facts']
        by_phenomenon = {}
        for fact in facts:
            if fact['aggregation'] == 'by_phenomenon':
                key = (fact['product'], fact['title'], fact['level'])
                by_phenomenon.setdefault(key, []).append(fact)
        historical = [fact for fact in facts if fact['aggregation'] != 'by_phenomenon']
        if historical:
            highest = min(historical, key=lambda fact: fact['level'])
            by_phenomenon[(highest['product'], highest['title'], None)] = historical
        for group_key, observations in by_phenomenon.items():
            highest = min(observations, key=lambda fact: fact['level'])
            category = groups.setdefault(group_key, {'category_id': f'PRODUCT-{len(groups)+1}',
                    'product': highest['product'], 'title': highest['title'], 'priority': highest['level'],
                    'objects': [], 'source_rule_ids': [], 'affected_object_count': 0})
            category['priority'] = min(category['priority'], highest['level'])
            category['objects'].append({**highest, 'facts': observations})
            category['source_rule_ids'] = list(dict.fromkeys([*category['source_rule_ids'], *[f['check_id'] for f in observations]]))
            category['affected_object_count'] += 1
    counts = {level: sum(group['priority'] == level for group in groups.values()) for level in LEVELS}
    object_counts = {level: sum(item['level'] == level for item in objects.values()) for level in LEVELS}
    return {'counts': counts, 'object_counts': object_counts, 'problem_count': len(groups),
            'affected_total': len(objects), 'result_count': raw_results, 'categories': list(groups.values()),
            'objects': [item for group in groups.values() for item in group['objects']],
            'checks': dict(checks), 'limitations': list(dict.fromkeys(limitations)),
            'count_basis': '等级统计按各问题现象与等级归类。涉及对象按稳定身份去重，单个对象的最高等级和原始记录分别统计。'}


def with_product_summary(model, modules):
    """Compose desktop facts from saved judgments, retaining the vCenter source."""
    if not modules:
        return model
    risk = product_risk_view(modules)
    if not any('risk_assessment' in check for module in modules for check in module.get('checks', [])):
        return model
    base = model.get('vcenter_caliber', model.get('caliber') or {})
    def add(value, extra):
        return value + extra if type(value) is int and value >= 0 else None
    counts = {level: add((base.get('counts') or {}).get(level), risk['counts'][level]) for level in LEVELS}
    known = {level: (counts[level] if counts[level] is not None else risk['counts'][level]) for level in LEVELS}
    limited = bool((base.get('health') or {}).get('assessment_limited') or risk['checks'].get('insufficient')
                   or risk['checks'].get('legacy') or risk['checks'].get('ungraded') or any(value is None for value in counts.values()))
    label = ('危险' if known['P1'] else '需要关注' if known['P2'] else '存在整改事项' if known['P3']
             else '评估受限' if limited else model.get('health_label') or '健康')
    caliber = {**base, 'counts': counts, 'problem_count': add(base.get('problem_count'), risk['problem_count']),
               'affected_total': add(base.get('affected_total'), risk['affected_total']),
               'health': {**(base.get('health') or {}), 'label': label, 'assessment_limited': limited,
                          'explanation': '综合展示按已保存的产品分级汇总；vCenter 原始结论单独保留，缺口不计为通过。'}}
    from .customer_text import client_text
    rows = [{'key': category['category_id'], 'title': client_text(category['title']), 'priority': category['priority'],
             'count': category['affected_object_count'], 'unit': '个', 'product': category['product'], 'category': category}
            for category in risk['categories']]
    original_attention = model.get('vcenter_attention', model.get('attention') or [])
    attention = [*original_attention, *[{'kind': row['priority'], 'title': row['title'],
                                        'detail': f"{row['product'].upper()} · {row['count']} 个对象"} for row in rows]]
    attention.sort(key=lambda item: ({'P1': 0, 'P2': 1, 'P3': 2}.get(item['kind'], 3)))
    return {**model, 'caliber': caliber, 'vcenter_caliber': base, 'health_label': label,
            'product_summary': risk, 'product_problem_rows': rows, 'attention': attention[:5],
            'vcenter_attention': original_attention, 'comparison_scope': 'vCenter' if model.get('comparison') else ''}
