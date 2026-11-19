"""Offline report export from the recorded results of one standard inspection."""
from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from vstacklens.application.artifact_safety import ensure_artifacts_safe, sanitize_text, scoped_scan_receipts
from vstacklens.application.logging_config import get_logger
from vstacklens.application.report_names import next_environment_title, output_names
from vstacklens.db.inspection_scope import NON_DIAGNOSTIC_RUN
from vstacklens.db.repositories import insert_report


LOGGER = get_logger(__name__)
REPORT_TYPES = {"html": "html_package", "docx": "docx", "pdf": "pdf", "json": "json", "zip": "zip"}
FORMAT_ALIASES = {"html_package": "html", "word": "docx"}
REPLAY_METADATA = "report_replay"


class ReportRegenerationUnavailable(ValueError):
    """A localized reason why the selected run or formats cannot be exported."""


def _checks(report):
    return sorted(
        (row["result_id"], row["vcenter_id"], row["customer_id"], row["object_type"], row["object_key"],
         row["rule_id"], row["result_status"], row.get("risk_level") or "",
         (row.get("evidence", {}).get("rule_snapshot") or {}).get("sha256", ""))
        for row in report.caliber_inputs.get("object_results", [])
    )


def _judgment_digest(report):
    caliber = report.customer_caliber
    findings = sorted(
        (str(row.get("category_id") or ""), str(row.get("rule_id") or ""),
         str(row.get("risk_level") or ""), str(row.get("object_key") or row.get("object_name") or ""))
        for row in caliber.get("findings", [])
    )
    exceptions = sorted(
        (row.rule_id, str(row.evidence.get("object_key") or row.object_name))
        for row in report.exception_findings
    )
    values = (
        report.health_score.label, report.health_score.score, report.health_score.assessment_limited,
        report.risk_summary.model_dump(), report.environment_summary.result_status_summary,
        report.asset_inventory.get("summary"), _checks(report), findings, exceptions,
    )
    return hashlib.sha256(json.dumps(values, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def remember_report_source(conn, report) -> None:
    """Record a compact check against silently changing a published judgment."""
    metadata = {
        "version": 1,
        "judgment_sha256": _judgment_digest(report),
        "generated_at": report.report_info.generated_at,
        "history_comparison": report.appendix.get("history_comparison") or {},
    }
    conn.execute(
        "UPDATE inspection_runs SET asset_summary_json=json_set(COALESCE(asset_summary_json,'{}'),"
        " '$.report_replay',json(?)) WHERE run_id=?",
        (json.dumps(metadata, ensure_ascii=False), report.report_info.run_id),
    )


def _requested_formats(formats, reports):
    if formats is None:
        saved = {row["report_type"] for row in reports}
        formats = tuple(kind for kind, report_type in REPORT_TYPES.items() if report_type in saved or kind in saved)
    kinds = []
    for value in formats:
        kind = str(value).strip().casefold()
        kind = FORMAT_ALIASES.get(kind, kind)
        if kind not in REPORT_TYPES:
            raise ReportRegenerationUnavailable("所选报告格式不支持重新生成，可选择 HTML、Word、PDF、JSON 或 ZIP。")
        if kind not in kinds:
            kinds.append(kind)
    if not kinds:
        raise ReportRegenerationUnavailable("没有可重新生成的报告格式，请至少选择一种格式。")
    return kinds


def _missing_run(run_id):
    reasons = {
        "integrated-": "综合巡检库保留分目标检查，缺少原综合交付的完整报告快照，暂不能重新生成。",
        "deep": "深度巡检需原数据集和对应的报告材料，不能仅凭标准巡检库重新生成。",
        "ds-": "深度巡检需原数据集和对应的报告材料，不能仅凭标准巡检库重新生成。",
        "ucrun_": "兼容性巡检库只保留结果摘要，缺少原报告的逐项兼容性材料，暂不能重新生成。",
        "logrun_": "日志分析库只保留结果摘要，缺少原报告的完整诊断证据，暂不能重新生成。",
    }
    return ReportRegenerationUnavailable(next(
        (reason for prefix, reason in reasons.items() if run_id.startswith(prefix)),
        "当前数据库找不到这次标准巡检，或所选报告类型不支持重新生成。",
    ))


def _published_model(reports, rebuilt):
    """Use a saved internal result only if it still matches the run in the DB."""
    from vstacklens.reports.customer_caliber import ensure_report
    from vstacklens.reports.report_model import ReportData

    checks = _checks(rebuilt)
    for row in reports:
        if row["report_type"] != "json":
            continue
        path = Path(row["file_path"] or "")
        if not path.is_absolute() or str(path).startswith(("\\\\", "//")) or path.suffix.lower() != ".json":
            continue
        try:
            saved = ReportData.model_validate_json(path.read_bytes())
            if (saved.report_info.run_id != rebuilt.report_info.run_id
                    or saved.product_modules or not saved.customer_caliber
                    or saved.asset_inventory != rebuilt.asset_inventory
                    or _checks(saved) != checks):
                continue
            before = _judgment_digest(saved)
            ensure_report(saved)
            if _judgment_digest(saved) == before:
                return saved
        except (OSError, ValueError, KeyError, TypeError):
            continue
    return None


def _load_report(conn, run, reports):
    from vstacklens.application.report_memory import check_report_memory
    from vstacklens.reports.context_builder import ReportContextBuilder
    from vstacklens.reports.document_output import prepare_customer_names
    from vstacklens.reports.report_model import ReportDataFactory
    from vstacklens.reports.rule_provenance import snapshot_from

    run_id = run["run_id"]
    snapshots = conn.execute(
        "SELECT snapshot_id,object_count,customer_id,site_id,vcenter_id FROM inventory_snapshots "
        "WHERE run_id=? AND snapshot_type='full'", (run_id,),
    ).fetchall()
    if len(snapshots) != 1 or any(snapshots[0][key] != run[key] for key in ("customer_id", "site_id", "vcenter_id")):
        raise ReportRegenerationUnavailable("找不到与本次巡检对应的资产快照，无法重新生成报告。")
    if conn.execute(
        "SELECT 1 FROM inventory_objects WHERE run_id=? AND (snapshot_id!=? OR customer_id!=? OR vcenter_id!=?) LIMIT 1",
        (run_id, snapshots[0]["snapshot_id"], run["customer_id"], run["vcenter_id"]),
    ).fetchone():
        raise ReportRegenerationUnavailable("保存的资产不属于本次巡检，无法重新生成报告。")
    if check_report_memory(conn, run_id)["status"] == "insufficient":
        raise ReportRegenerationUnavailable("可用内存不足，暂无法重新生成报告，请关闭其他程序后重试。")
    prepare_customer_names()
    context = ReportContextBuilder().build(conn, run_id, include_history=False)
    results = context["object_results"]
    if (snapshots[0]["object_count"] != context["asset_total"]
            or context["asset_summary"].get("vCenter") != 1
            or not any(row["result_status"] in {"passed", "failed"} for row in results)
            or any(row["customer_id"] != run["customer_id"] or row["vcenter_id"] != run["vcenter_id"]
                   for row in results)):
        raise ReportRegenerationUnavailable("这次巡检的资产快照或逐项检查结果不完整，无法重新生成报告。")

    metadata = json.loads(run["asset_summary_json"] or "{}").get(REPLAY_METADATA)
    if metadata is not None:
        if not isinstance(metadata, dict) or metadata.get("version") != 1 or not metadata.get("judgment_sha256"):
            raise ReportRegenerationUnavailable("这次巡检的报告来源记录无法识别，无法确认原结论。")
        context["run"]["updated_at"] = metadata["generated_at"]
        context["history_comparison"] = metadata["history_comparison"]
    report = ReportDataFactory().from_context(context)
    expected = metadata.get("judgment_sha256") if metadata else None
    if expected and _judgment_digest(report) == expected:
        return report, context
    saved = _published_model(reports, report)
    if saved and (not expected or _judgment_digest(saved) == expected):
        # The published model includes its own findings, approved exceptions
        # and comparison. Current mutable context could replace that evidence.
        return saved, {"run": context["run"]}
    if expected:
        raise ReportRegenerationUnavailable("保存的检查结果与原报告结论校验不一致，无法按原结论重新生成。")

    # Earlier databases have no report fingerprint. Recover only when the
    # saved rule definitions and recorded failed counts still agree.
    raw_failures = Counter(row["risk_level"] for row in results if row["result_status"] == "failed")
    recorded = json.loads(run["risk_summary_json"] or "{}")
    levels = {"P1", "P2", "P3", "P4"}
    if (not levels <= recorded.keys() or any(raw_failures[level] != recorded[level] for level in levels)
            or set(raw_failures) - levels or context["exception_findings"]
            or not all(snapshot_from(row) for row in results)):
        raise ReportRegenerationUnavailable("早期巡检缺少原报告快照或当次规则、例外证据，无法确认原结论。")
    return report, context


def _render(report, context, formats, workspace, name, secrets):
    from vstacklens.reports.exporter import ReportExportEngine
    from vstacklens.reports.html_package import HtmlReportPackageBuilder
    from vstacklens.reports.pdf_report import PdfReportEngine

    package = workspace / name
    produced = {}
    if "html" in formats or "zip" in formats:
        html_dir = package if "html" in formats else workspace / "zip-source" / name
        entry, zipped = HtmlReportPackageBuilder().render(
            report, context, html_dir, zip_package="zip" in formats, secrets=secrets,
        )
        if "html" in formats:
            produced["html"] = entry
        if zipped is not None:
            produced["zip"] = zipped if "html" in formats else zipped.rename(workspace / (name + ".zip"))
    if "docx" in formats:
        produced["docx"] = ReportExportEngine().render(report, package / (name + ".docx"), secrets=secrets)[0]
    if "pdf" in formats:
        produced["pdf"] = PdfReportEngine().render(
            report, package / (name + ".pdf"), report_context=context, secrets=secrets,
        )
    if "json" in formats:
        # Keep the internal full result beside the customer package, as the
        # original inspection does. Sharing the folder must not include it.
        produced["json"] = workspace / (name + "_inspection_result.json")
        report.write_json(produced["json"])
    scan_paths = list(produced.values())
    if "html" in formats:
        scan_paths.append(package / "data/customer_report_payload.json")
    ensure_artifacts_safe(scan_paths, secrets=secrets)
    return {kind: produced[kind].relative_to(workspace) for kind in formats}


def _register(db, run, workspace, root, relative_paths, name):
    destination = root / name
    package = workspace / name
    paths = {kind: root / relative for kind, relative in relative_paths.items()}
    reserved = False
    copied = []
    try:
        with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True, timeout=1)) as conn, conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM inspection_runs WHERE run_id=?", (run["run_id"],)).fetchone()
            if row is None or dict(row) != run:
                raise ReportRegenerationUnavailable("原巡检记录已变化，请刷新后重新选择。")
            # Reserve the name exclusively before moving this invocation's
            # staged files. A competing export cannot overwrite this folder.
            if package.is_dir():
                destination.mkdir()
                reserved = True
                for child in package.iterdir():
                    child.rename(destination / child.name)
            for relative in relative_paths.values():
                if relative.parent == Path("."):
                    sibling = root / relative
                    with (workspace / relative).open("rb") as source, sibling.open("xb") as exported:
                        copied.append(sibling)
                        shutil.copyfileobj(source, exported)
            for kind, path in paths.items():
                insert_report(conn, run["run_id"], run["customer_id"], run["site_id"], run["vcenter_id"],
                              str(path), report_type=REPORT_TYPES[kind], report_name=name)
    except BaseException as exc:
        for path in copied:
            path.unlink(missing_ok=True)
        if reserved:
            shutil.rmtree(destination)
        if isinstance(exc, FileExistsError):
            raise ReportRegenerationUnavailable("生成期间出现同名报告，未覆盖，请重新生成。") from None
        raise
    return paths


@scoped_scan_receipts
def regenerate_standard_reports(db, root, run_id, formats, *, secrets=()):
    db, root = Path(db).expanduser().absolute(), Path(root).expanduser().absolute()
    stage = "读取巡检记录"
    try:
        if not db.is_file():
            raise ReportRegenerationUnavailable("当前设置的巡检数据库不存在，无法重新生成报告。")
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            row = conn.execute("SELECT * FROM inspection_runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None:
                raise _missing_run(run_id)
            run = dict(row)
            if not conn.execute(
                f"SELECT 1 FROM inspection_runs r WHERE r.run_id=? AND ({NON_DIAGNOSTIC_RUN})", (run_id,)
            ).fetchone():
                raise ReportRegenerationUnavailable("这次巡检只保存了连接诊断，没有可用于重生成的检查结果。")
            delivery_failed = run["run_status"] == "failed" and run["current_stage"] == "delivery_failed"
            if run["run_status"] not in {"success", "partial"} and not delivery_failed:
                raise ReportRegenerationUnavailable("这次巡检尚未完成有效评估，不能重新生成健康报告。")
            reports = conn.execute(
                "SELECT report_type,file_path FROM reports WHERE run_id=? AND customer_id=? AND site_id=? "
                "AND vcenter_id=? AND report_status='success' ORDER BY rowid",
                (run_id, run["customer_id"], run["site_id"], run["vcenter_id"]),
            ).fetchall()
            selected = _requested_formats(formats, reports)
            report, context = _load_report(conn, run, reports)
            existing = output_names(root)
            existing |= {item.removesuffix("_inspection_result") for item in existing}
            name = next_environment_title(
                conn, run["vcenter_id"], report.customer_info.customer_name, report.customer_info.vcenter,
                existing=existing,
            )
        report.report_info.report_title = name
        stage = "生成并扫描报告"
        root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(prefix=".vsl-regen-", dir=root) as temporary:
            workspace = Path(temporary)
            paths = _render(report, context, selected, workspace, name, secrets)
            stage = "登记报告"
            return _register(db, run, workspace, root, paths, name)
    except ReportRegenerationUnavailable:
        raise
    except Exception as exc:
        reason = sanitize_text(exc, *secrets, max_chars=300)
        LOGGER.error("报告重新生成失败 阶段=%s 异常类型=%s 原因=%s", stage, type(exc).__name__, reason)
        raise ReportRegenerationUnavailable(f"重新生成报告失败（{stage}）：{reason}") from None
