from contextlib import closing
import sqlite3

import pytest

from vstacklens.application.caliber_cache import run_fingerprint,run_fingerprints,snapshot_state
from test_m1_end_to_end import run_fixture,FIXTURES


@pytest.mark.parametrize('table,column',[
    ('inspection_runs','error_message'),('customers','customer_name'),('sites','site_name'),
    ('vcenters','name'),('inventory_objects','properties_json'),('rule_results','evidence_json'),
    ('findings','title'),('rules','definition_json'),('reports','report_name'),
])
def test_batched_full_fingerprints_match_original_after_in_place_changes(tmp_path,table,column):
    db=tmp_path/'data.db'
    run=run_fixture(db,FIXTURES/'inventory_fail.json',tmp_path/'fixture.html')
    snapshots={run:snapshot_state(db,run)}
    before=run_fingerprint(db,run,snapshots[run])
    assert run_fingerprints(db,snapshots)=={run:before}
    with closing(sqlite3.connect(db)) as conn,conn:
        row=conn.execute('SELECT rowid FROM '+table+' ORDER BY rowid LIMIT 1').fetchone()
        assert row is not None
        conn.execute('UPDATE '+table+' SET '+column+'=? WHERE rowid=?',('{"offline_change":1}',row[0]))
    after=run_fingerprint(db,run,snapshot_state(db,run))
    assert after!=before
    assert run_fingerprints(db,{run:snapshot_state(db,run)})=={run:after}
