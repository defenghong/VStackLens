from datetime import datetime
import json
from pathlib import Path

from vstacklens.application.inspection_runner import InspectionRunner, MockRunRequest
from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.report_names import read_identity, report_environment, report_name
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import ensure_default_scope
from vstacklens.reports.context_builder import ReportContextBuilder
from vstacklens.reports.report_model import ReportDataFactory


PROJECT = Path(__file__).resolve().parents[1]


def test_customer_edits_freeze_per_run_and_preserve_archive_and_old_reports(tmp_path):
    db = tmp_path / "app.db"
    init_db(db)
    with connect(db) as conn, conn:
        owner, _, environment = ensure_default_scope(conn, "mock-vcenter.local", customer_name="客户甲")
    snapshots = []
    for index, customer in enumerate(("客户甲", "客户乙", "")):
        folder = tmp_path / "reports" / str(index)
        result = InspectionRunner().run_mock(MockRunRequest(
            db_path=db,
            rulepack_path=PROJECT / "rulepacks" / "builtin-vsphere-v1",
            report_dir=folder,
            fixture_path=PROJECT / "tests" / "fixtures" / "inventory_pass.json",
            environment_id=environment,
            customer_name=customer,
        ))
        payload = json.loads((result.report_dir / "data" / "customer_report_payload.json").read_text(encoding="utf-8"))
        assert payload["document"]["customer"] == customer
        with connect(db) as conn:
            saved = conn.execute(
                "SELECT customer_id,vcenter_id,asset_summary_json FROM inspection_runs WHERE run_id=?", (result.run_id,)
            ).fetchone()
            assert (saved["customer_id"], saved["vcenter_id"]) == (owner, environment)
            identity = read_identity(saved["asset_summary_json"])
            assert identity["customer_name"] == customer
            prefix = (customer + "虚拟化巡检-" if customer else "虚拟化巡检报告-") + "mock-vcenter.local-"
            assert identity["report_name"].startswith(prefix)
            assert identity['version'] == 2
            assert identity["document_title"] == identity['report_name']
            assert payload["document"]["title"] == identity["document_title"]
            assert {row[0] for row in conn.execute(
                "SELECT report_name FROM reports WHERE run_id=? AND report_type='html_package'", (result.run_id,)
            )} == {identity["report_name"]}
        snapshots.append((result, customer, identity["report_name"], result.report_path.read_bytes()))
    service = InspectionService(config_path=tmp_path / "isolated.json")
    history = {r.run_id: r for r in service.list_report_history(db, environment_id=environment)}
    reports = {r.run_id: r for r in service.list_report_packages(db, environment_id=environment)}
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM vcenters").fetchone()[0] == 1
        assert conn.execute("SELECT customer_name FROM customers WHERE customer_id=?", (owner,)).fetchone()[0] == "客户甲"
        for result, expected, title, content in snapshots:
            assert history[result.run_id].customer_name == expected
            assert reports[result.run_id].customer_name == expected
            assert reports[result.run_id].title == title
            assert result.report_path.read_bytes() == content
            report = ReportDataFactory().from_context(ReportContextBuilder().build(conn, result.run_id))
            assert report.customer_info.customer_name == expected


def test_minute_collision_is_per_full_title():
    stamp = datetime(2026, 11, 4, 15, 50)
    first = report_name("甲", "生产", now=stamp)
    assert report_name("甲", "生产", now=stamp, existing=[first]) == first + "-2"
    assert report_name("乙", "生产", now=stamp, existing=[first]).endswith("-1550")
    assert report_name("甲", "生产", now=stamp.replace(minute=51), existing=[first]).endswith("-1551")
    assert read_identity("{}") is None
    assert read_identity("invalid") is None


def test_report_title_uses_short_env_and_canonical_suffix_for_each_task_type():
    stamp = datetime(2026, 11, 5, 14, 30)
    assert report_environment("生产", "vc.invalid:8443", host="vc.invalid") == "生产"
    assert report_environment("VC.INVALID", "vc.invalid:8443", host="vc.invalid") == "vc.invalid:8443"
    assert report_environment("", "192.0.2.1") == "192.0.2.1"
    for targets, suffix in [
        ([], ""), (["nsx"], "（含NSX）"), (["avi"], "（含AVI）"), (["avi", "nsx", "nsx"], "（含NSX、AVI）"),
    ]:
        assert report_name("客户甲", "生产", now=stamp, products=targets) == f"客户甲虚拟化巡检-生产{suffix}-20261105-1430"
    assert report_name("", "vc.invalid", kind="deep", now=stamp) == "虚拟化巡检报告-vc.invalid（深度）-20261105-1430"
    assert report_name("", "生产", kind="upgrade", now=stamp) == "虚拟化巡检报告-生产（兼容性）-20261105-1430"
