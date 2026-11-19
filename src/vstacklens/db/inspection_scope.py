"""Query boundaries for regular archive reads and validated desktop browsing groups."""
import json
from pathlib import Path


NON_DIAGNOSTIC_RUN = """
    COALESCE(r.current_stage,'')!='connection_failed'
    AND NOT EXISTS(
        SELECT 1 FROM inventory_objects o WHERE o.run_id=r.run_id AND o.object_type='vCenter'
          AND CASE WHEN json_valid(o.properties_json) THEN
            (COALESCE(json_extract(o.properties_json,'$.collection_mode'),
                      json_extract(o.properties_json,'$.properties.collection_mode'),'')='connection_failed'
             OR COALESCE(json_extract(o.properties_json,'$.connected'),
                         json_extract(o.properties_json,'$.properties.connected'),1)=0)
          ELSE 0 END
    )
"""


def connection_path(conn):
    return next((row[2] for row in conn.execute("PRAGMA database_list") if row[1] == "main"), "")


def run_scope(db_path, environment_id=None, environment_group=None):
    """Return a bound SQL predicate for inspection_runs aliased as r."""
    if environment_group is None:
        if environment_id is None:
            return "1", ()
        return "r.vcenter_id=?", (environment_id,)
    if not db_path or Path(db_path).resolve() != Path(environment_group.db_path).resolve():
        return "0", ()
    if environment_id is not None and environment_id not in environment_group.member_ids:
        return "0", ()
    selected, parameters = environment_group.sql_filter("r.run_id")
    owners = json.dumps(environment_group.member_ids)
    return f"({selected}) AND r.vcenter_id IN (SELECT value FROM json_each(?))", (*parameters, owners)
