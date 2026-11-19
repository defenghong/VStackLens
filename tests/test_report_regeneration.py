from __future__ import annotations

from contextlib import closing
from datetime import datetime
import json
from pathlib import Path
import re
import sqlite3
from zipfile import ZipFile

import fitz
import pytest
from docx import Document

from vstacklens.application import report_names
from vstacklens.application.inspection_runner import InspectionRunner, MockRunRequest
from vstacklens.application.inspection_service import (
    DesktopInspectionConfig, InspectionService, ReportRegenerationUnavailable,
)
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import ensure_default_scope, insert_run, update_run


ROOT = Path(__file__).resolve().parents[1]


def _source_run(tmp_path, *, everything=False):
    db = tmp_path / "inspection.db"
    output = tmp_path / "original"
    result = InspectionRunner().run_mock(MockRunRequest(
        db_path=db, rulepack_path=ROOT / "rulepacks" / "builtin-vsphere-v1",
        fixture_path=ROOT / "tests" / "fixtures" / "inventory_fail.json",
        report_dir=output, vcenter="replay.invalid", customer_name="离线客户",
        zip_report=everything,
        docx_out=output / "report.docx" if everything else None,
        pdf_out=output / "report.pdf" if everything else None,
    ))
    with closing(connect(db)) as conn:
        run = dict(conn.execute("SELECT * FROM inspection_runs WHERE run_id=?", (result.run_id,)).fetchone())
        reports = {r["report_type"]: Path(r["file_path"]) for r in conn.execute(
            "SELECT report_type,file_path FROM reports WHERE run_id=? AND report_status='success'", (result.run_id,),
        )}
    assert run["run_status"] == "success"
    return db, output, result.run_id, run, reports


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _opening(path):
    return _json(path.parent / "data/customer_report_payload.json")["document"]["opening"]


def _flat(text):
    return re.sub(r"\s+", "", text)


def _docx_text(path):
    return _flat("".join(node.text or "" for node in Document(path).element.body.xpath(".//w:t")))


def _pdf_text(path):
    with fitz.open(path) as document:
        return _flat("".join(page.get_text() for page in document))


def _service(tmp_path, db, output):
    service = InspectionService(config_path=tmp_path / "config.json")
    service.save_config(DesktopInspectionConfig(db_path=db, report_output_dir=output))
    return service


def test_regenerate_missing_standard_reports_preserves_judgments_and_links(tmp_path, monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 11, 18, 9, 30).astimezone(tz)

    db, original, run_id, run, saved = _source_run(tmp_path, everything=True)
    assert {"html_package", "docx", "pdf", "json", "zip"} <= saved.keys()
    original_model = _json(saved["json"])
    original_opening = _opening(saved["html_package"])
    original_word = _docx_text(saved["docx"])
    original_pdf = _pdf_text(saved["pdf"])
    moved = original.rename(tmp_path / "moved")
    prior_files = {path.relative_to(moved): path.read_bytes() for path in moved.rglob("*") if path.is_file()}

    output = tmp_path / "current"
    service = _service(tmp_path, db, output)
    monkeypatch.setattr(report_names, "datetime", Clock)
    with closing(connect(db)) as conn:
        collision = report_names.next_environment_title(conn, run["vcenter_id"], "离线客户", "replay.invalid")
        sibling_collision = report_names.next_environment_title(
            conn, run["vcenter_id"], "离线客户", "replay.invalid", existing={collision},
        )
    keep = output / collision
    keep.mkdir(parents=True)
    marker = keep / "existing.txt"
    marker.write_text("existing", encoding="utf-8")
    sibling = output / (sibling_collision + "_inspection_result.json")
    sibling.write_text('{"existing": true}', encoding="utf-8")

    paths = service.regenerate_run_reports(run_id)

    assert set(paths) == {"html", "docx", "pdf", "json", "zip"}
    assert all(p.is_file() for p in paths.values())
    assert all(paths[kind].parent.parent == output for kind in ("html", "docx", "pdf"))
    assert paths["json"].parent == paths["zip"].parent == output
    assert paths["html"].stem == paths["docx"].stem == paths["pdf"].stem == paths["html"].parent.name
    assert marker.read_text(encoding="utf-8") == "existing"
    assert _json(sibling) == {"existing": True}
    assert {path: (moved / path).read_bytes() for path in prior_files} == prior_files
    assert not original.exists()
    rebuilt = _json(paths["json"])
    for field in ("customer_info", "risk_summary", "overall_status", "asset_inventory", "caliber_inputs", "findings"):
        assert rebuilt[field] == original_model[field]
    regenerated_opening = _opening(paths["html"])
    for field in ("conclusion", "problem_text", "statistics", "priorities"):
        assert regenerated_opening[field] == original_opening[field]
    for former, current in ((original_word, _docx_text(paths["docx"])), (original_pdf, _pdf_text(paths["pdf"]))):
        for token in (regenerated_opening["conclusion"], regenerated_opening["statistics"]):
            assert _flat(token) in former and _flat(token) in current
    with ZipFile(paths["zip"]) as archive:
        entry = paths["html"].parent.name + "/" + paths["html"].name
        assert archive.read(entry) == paths["html"].read_bytes()

    with closing(connect(db)) as conn:
        assert dict(conn.execute("SELECT * FROM inspection_runs WHERE run_id=?", (run_id,)).fetchone()) == run
        registered = {r["report_type"]: Path(r["file_path"]) for r in conn.execute(
            "SELECT report_type,file_path FROM reports WHERE run_id=? AND report_status='success' ORDER BY rowid",
            (run_id,),
        )}
    assert registered["html_package"] == paths["html"]
    assert registered["docx"] == paths["docx"]
    assert registered["pdf"] == paths["pdf"]
    assert service.list_report_history(db, include_caliber=False)[0].report_path == paths["html"]
    assert service.desktop_report_formats(db, run_id) == {
        "HTML": paths["html"], "Word": paths["docx"], "PDF": paths["pdf"],
    }
    center = service.list_report_packages(db, output, environment_id=run["vcenter_id"])
    assert [(item.run_id, item.report_path) for item in center] == [(run_id, paths["html"])]


def test_rejects_incomplete_run_and_unsupported_report_type(tmp_path):
    db = tmp_path / "inspection.db"
    output = tmp_path / "reports"
    init_db(db)
    with closing(connect(db)) as conn, conn:
        scope = ensure_default_scope(conn, "replay.invalid")
        run_id = insert_run(conn, *scope, "manual")
        update_run(conn, run_id, "success", "success", 100)
    service = _service(tmp_path, db, output)

    with pytest.raises(ReportRegenerationUnavailable, match="资产快照"):
        service.regenerate_run_reports(run_id, ("html",))
    with pytest.raises(ReportRegenerationUnavailable, match="日志分析库只保留结果摘要"):
        service.regenerate_run_reports("logrun_saved", ("html",))
    with pytest.raises(ReportRegenerationUnavailable, match="所选报告格式不支持"):
        service.regenerate_run_reports(run_id, ("pptx",))
    assert not output.exists()


def test_changed_recorded_result_does_not_publish_replacement(tmp_path):
    db, _, run_id, _, saved = _source_run(tmp_path)
    output = tmp_path / "current"
    service = _service(tmp_path, db, output)
    with closing(connect(db)) as conn, conn:
        conn.execute(
            "DELETE FROM rule_results WHERE result_id IN "
            "(SELECT result_id FROM rule_results WHERE run_id=? AND result_status='passed' LIMIT 1)",
            (run_id,),
        )
    with pytest.raises(ReportRegenerationUnavailable, match="原报告结论校验不一致"):
        service.regenerate_run_reports(run_id, ("html",))
    assert not output.exists()
    assert saved["html_package"].is_file()


def test_registration_failure_rolls_back_files_and_rows(tmp_path, monkeypatch):
    from vstacklens.application import report_regeneration as module

    db, _, run_id, _, saved = _source_run(tmp_path)
    output = tmp_path / "current"
    service = _service(tmp_path, db, output)
    insert = module.insert_report

    def fail_second(conn, *args, **kwargs):
        if kwargs["report_type"] == "json":
            raise sqlite3.OperationalError("离线登记故障")
        return insert(conn, *args, **kwargs)

    monkeypatch.setattr(module, "insert_report", fail_second)
    with pytest.raises(ReportRegenerationUnavailable, match="登记报告.*离线登记故障"):
        service.regenerate_run_reports(run_id, ("HTML", "JSON"))
    assert not list(output.iterdir())
    assert saved["html_package"].is_file()
    with closing(connect(db)) as conn:
        paths = {Path(row[0]) for row in conn.execute("SELECT file_path FROM reports WHERE run_id=?", (run_id,))}
    assert paths == set(saved.values())
