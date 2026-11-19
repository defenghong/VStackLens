"""Group historical advice for display while retaining every original record."""
from __future__ import annotations


def historical_advice_groups(items, category):
    grouped = {}
    for item in items:
        advice = str(item.remediation or category.get('remediation_zh') or '请核查具体对象及对应证据。').strip()
        grouped.setdefault(advice, []).append(item)
    result = []
    saved = category.get('affected_objects') or []
    for advice, members in grouped.items():
        count = None
        if len(grouped) == 1 and isinstance(category.get('affected_object_count'), int):
            count = category['affected_object_count']
        elif saved:
            identities = set()
            complete = True
            for member in members:
                matches = [obj for obj in saved if obj.get('object_type') == member.object_type
                           and obj.get('object_name') == member.object_name and obj.get('object_key')]
                if len(matches) != 1:
                    complete = False
                    break
                identities.add((matches[0]['object_type'], matches[0]['object_key']))
            if complete:
                count = len(identities)
        # A missing identity is not an excuse to merge distinct same-name objects.
        caption = f'共 {count} 个对象' if count is not None else f'共 {len(members)} 条对象记录'
        result.append({'advice': advice, 'items': members, 'object_count': count, 'caption': caption})
    return result
