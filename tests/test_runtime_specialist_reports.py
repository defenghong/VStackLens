"""RX-03: independent specialist reports remain visible beside scoped inspections."""
from pathlib import Path
from contextlib import closing
from dataclasses import replace

import pytest

from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.environment_groups import EnvironmentGroup
from vstacklens.application.paths import upgrade_compat_database_path
from vstacklens.db.connection import connect, init_db


def _specialist(conn, root, kind, identifier, customer="专项客户", *, host="192.0.2.111"):
    folder = root / identifier
    folder.mkdir(parents=True)
    paths = {"HTML": folder / "index.html", "Word" if kind == "log" else "PDF": folder / ("body.docx" if kind == "log" else "body.pdf")}
    for path in paths.values():
        path.write_bytes(b"offline report-center fixture")
    stamp = "2026-11-12T01:00:00Z"
    if kind == "log":
        conn.execute("INSERT INTO log_analysis_runs(log_run_id,customer_name,report_title,support_bundle_path,support_bundle_name,problem_description,run_status,current_stage,progress_percent,summary_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                     (identifier, customer, "日志报告", "offline.zip", "offline.zip", "离线样本", "success", "success", 100, "{}", stamp, stamp))
        for fmt, path in paths.items():
            conn.execute("INSERT INTO log_analysis_reports(report_id,log_run_id,report_name,report_type,report_status,file_path,generated_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                         (identifier + fmt, identifier, "日志报告", "log_analysis_html" if fmt == "HTML" else "log_analysis_docx", "success", str(path), stamp, stamp, stamp))
    else:
        conn.execute("INSERT INTO upgrade_compat_runs(run_id,customer_name,report_title,collection_mode,target_release,vcenter_host,vsan_check_mode,run_status,current_stage,progress_percent,summary_json,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                     (identifier, customer, "兼容性报告", "vcenter", "ESXi 8.0 U3", host, "auto", "success", "success", 100, "{}", stamp, stamp))
        for fmt, path in paths.items():
            conn.execute("INSERT INTO upgrade_compat_reports(report_id,run_id,report_name,report_type,report_status,file_path,generated_at,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
                         (identifier + fmt, identifier, "兼容性报告", "upgrade_compat_html" if fmt == "HTML" else "upgrade_compat_pdf", "success", str(path), stamp, stamp, stamp))
    return paths


@pytest.fixture
def specialist_library(tmp_path):
    db = tmp_path / "inspection.db"
    compat = upgrade_compat_database_path(db)
    init_db(db)
    init_db(compat)
    service = InspectionService(config_path=tmp_path / "config.json", upgrade_compat_service=object())
    env_a = service.save_environment_archive(db, name="环境甲", customer_name="环境客户甲", address="192.0.2.111")
    env_b = service.save_environment_archive(db, name="环境乙", customer_name="环境客户乙", address="192.0.2.111")
    with closing(connect(db)) as conn, conn:
        log = _specialist(conn, tmp_path / "reports", "log", "log-one")
    with closing(connect(compat)) as conn, conn:
        upgrade = _specialist(conn, tmp_path / "reports", "upgrade", "upgrade-one")
    return service, db, compat, env_a, env_b, log, upgrade


def test_independent_reports_are_visible_with_or_without_environment_scope(specialist_library):
    service, db, compat, a, b, log, upgrade = specialist_library
    for env in (None, a, b):
        items = service.list_report_packages(db, compat_db_path=compat, environment_id=env)
        assert {item.report_type for item in items} == {"日志分析报告", "升级兼容性报告"}
        assert len(items) == 2
        for item in items:
            assert item.run_id is None and item.environment_id is None
            assert item.specialist_run_id in {"log-one", "upgrade-one"}
            assert "专项客户 / 独立" in item.scope_name
            assert all(path.is_file() for path in item.available_formats.values())
        assert next(i for i in items if i.report_type == "日志分析报告").available_formats == log
        assert next(i for i in items if i.report_type == "升级兼容性报告").available_formats == upgrade


def test_same_name_same_ip_specialist_runs_never_merge_or_borrow_scope(specialist_library, tmp_path):
    service, db, compat, a, _, _, _ = specialist_library
    with closing(connect(db)) as conn, conn:
        _specialist(conn, tmp_path / "reports", "log", "log-two", customer="专项客户")
    with closing(connect(compat)) as conn, conn:
        _specialist(conn, tmp_path / "reports", "upgrade", "upgrade-two", customer="另一客户")
    items = service.list_report_packages(db, compat_db_path=compat, environment_id=a)
    assert len(items) == 4
    assert {i.specialist_run_id for i in items} == {"log-one", "log-two", "upgrade-one", "upgrade-two"}
    assert next(i for i in items if i.specialist_run_id == "upgrade-two").customer_name == "另一客户"
    assert all(i.environment_id is None and i.run_id is None for i in items)


def test_default_call_reads_paired_and_legacy_compatibility_databases(specialist_library, tmp_path):
    service, db, compat, a, _, _, _ = specialist_library
    with closing(connect(db)) as conn, conn:
        _specialist(conn, tmp_path / "reports", "upgrade", "legacy-upgrade", customer="旧任务客户")
    for args in ({}, {"environment_id": a}):
        items = service.list_report_packages(db, **args)
        assert {i.specialist_run_id for i in items} == {"log-one", "upgrade-one", "legacy-upgrade"}
        assert len([i for i in items if i.report_type == "升级兼容性报告"]) == 2


def test_missing_specialist_files_do_not_remain_openable(specialist_library):
    service, db, compat, a, _, log, upgrade = specialist_library
    log["HTML"].unlink()
    upgrade["PDF"].unlink()
    items = service.list_report_packages(db, compat_db_path=compat, environment_id=a)
    by_id = {i.specialist_run_id: i for i in items}
    assert by_id["log-one"].available_formats == {"Word": log["Word"]}
    assert by_id["log-one"].report_path == log["Word"]
    assert by_id["upgrade-one"].available_formats == {"HTML": upgrade["HTML"]}
    assert "缺失" in by_id["log-one"].status and "缺失" in by_id["upgrade-one"].status
    log["Word"].unlink()
    upgrade["HTML"].unlink()
    missing = service.list_report_packages(db, compat_db_path=compat, environment_id=a)
    assert len(missing) == 2
    assert all(i.report_path is None and not i.available_formats and i.status == "文件缺失" for i in missing)


def test_independent_reports_respect_ignored_paths_and_invalid_group(specialist_library):
    service, db, compat, a, _, _, _ = specialist_library
    first = service.list_report_packages(db, compat_db_path=compat, environment_id=a)[0]
    assert service.remove_report_center_item(db, first)
    remaining = service.list_report_packages(db, compat_db_path=compat, environment_id=a)
    assert len(remaining) == 1 and remaining[0].report_dir != first.report_dir
    group = EnvironmentGroup(db, "sample", a, (a,), (), "离线", None, "", "")
    assert len(service.list_report_packages(db, compat_db_path=compat, environment_group=group)) == 1
    assert not service.list_report_packages(db, compat_db_path=compat, environment_group=replace(group, db_path=db.with_name("other.db")))
