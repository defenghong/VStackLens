"""Medium-specific reference projection from one canonical document.

Only unused reference variants are removed. Inspection facts, object rows,
ordering, counts, grades, advice and source evidence are never filtered here.
"""
from copy import deepcopy


def prepare_customer_names():
    """Reports need the same rule names even when a Qt application is present."""
    from vstacklens.reports.customer_caliber import yaml_rules
    yaml_rules()


def add_collection_notice(document, report):
    """Add a saved partial-collection notice to the shared opening."""
    reason = (report.report_presentation or {}).get('collection_partial')
    if not reason:
        return document
    output = deepcopy(document)
    opening = output['opening']
    opening['statistics'] = ' '.join(value for value in (opening.get('statistics', ''), str(reason)) if value)
    was_healthy = opening.get('conclusion') == '健康'
    if was_healthy:
        opening['conclusion'] = '评估受限'
    report_context = (output.get('metadata') or {}).get('report_context') or {}
    score = report_context.get('health_score')
    if isinstance(score, dict):
        score['assessment_limited'] = True
        if was_healthy:
            score['label'] = '评估受限'
    caliber = report_context.get('customer_caliber') or {}
    health = caliber.get('health') if isinstance(caliber, dict) else None
    if isinstance(health, dict):
        health['assessment_limited'] = True
        if was_healthy:
            health['label'] = '评估受限'
    return output


def document_for_medium(document,medium):
    if medium not in ('pdf','word','html'):
        raise ValueError('Unknown report medium')
    output=deepcopy(document)
    seen=set()
    def visit(node):
        if isinstance(node,dict):
            if id(node) in seen:return
            seen.add(id(node))
            variants=node.pop('references',None)
            if variants is not None:
                selected=variants[medium]
                if isinstance(selected,str):node['reference']=selected
                else:
                    for key,value in selected.items():
                        if key in node:node[key]=deepcopy(value)
            for value in node.values():visit(value)
        elif isinstance(node,list):
            for value in node:visit(value)
    visit(output)
    return output
