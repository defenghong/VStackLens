"""Read a projected SDK inventory without substituting it for full cached properties."""
from __future__ import annotations


def object_key(obj):
    return type(obj), obj._GetMoId(), obj._GetServerGuid()


def read_properties(collector, groups, cancelled, page_received):
    from pyVmomi import vmodl
    from vstacklens.collection.property_snapshot import SnapshotCancelledError

    pc = vmodl.query.PropertyCollector
    groups = [(kind, paths, objects) for kind, paths, objects in groups if objects]
    expected = {object_key(obj): set(paths) for _, paths, objects in groups for obj in objects}
    if not expected:
        return {}, 0
    specs = [
        pc.FilterSpec(
            propSet=[pc.PropertySpec(type=kind, all=False, pathSet=list(paths))],
            objectSet=[pc.ObjectSpec(obj=obj, skip=False) for obj in objects],
            reportMissingObjectsInResults=True,
        )
        for kind, paths, objects in groups
    ]
    rows = {}
    tokens = set()
    token = None
    try:
        result = collector.RetrievePropertiesEx(specs, pc.RetrieveOptions(maxObjects=min(1000, len(expected))))
        while result is not None:
            token = result.token or None
            if cancelled():
                raise SnapshotCancelledError("批量清单读取已取消")
            for entry in result.objects or []:
                key = object_key(entry.obj)
                if key not in expected:
                    continue
                row = rows.setdefault(key, {})
                for prop in entry.propSet or []:
                    if prop.name in expected[key]:
                        row[prop.name] = prop.val
                for missing in entry.missingSet or []:
                    row.pop(missing.path, None)
            if token is None:
                missing_count = sum(len(paths - rows.get(key, {}).keys()) for key, paths in expected.items())
                page_received()
                return rows, missing_count
            if token in tokens or len(tokens) >= max(64, len(expected) * 2):
                raise RuntimeError("批量属性续页未完成")
            tokens.add(token)
            page_received()
            result = collector.ContinueRetrievePropertiesEx(token)
        raise RuntimeError("批量属性读取未返回完整结果")
    finally:
        if token is not None:
            try:
                collector.CancelRetrievePropertiesEx(token)
            except Exception:
                # The enclosing SDK session also owns the lifetime of the cursor.
                pass
