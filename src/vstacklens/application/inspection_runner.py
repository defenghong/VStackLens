from __future__ import annotations

import inspect
import json
import os
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace, field
from pathlib import Path
from typing import Any

from vstacklens.application.connection_probe import (
    ProbeResult,
    classify_connection_failure,
    diagnostic_properties,
    format_connection_diagnostic,
    log_connection_failure,
    merge_vcenter_diagnostics,
    normalize_vcenter_address,
    redact_diagnostic_credentials,
    redact_sensitive,
    socket_probe,
)
from vstacklens.collection.mock_collector import MockCollector
from vstacklens.collection import tls_policy
from vstacklens.collection.planner import CollectionPlanner
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
from vstacklens.core.context import RunContext
from vstacklens.core.time import utc_now_iso
from vstacklens.db.connection import connect, init_db
from vstacklens.db.repositories import (
    ensure_default_scope,
    finalize_run_summary,
    insert_report,
    insert_rule,
    insert_rule_result,
    insert_run,
    update_run,
)
from vstacklens.findings.deduplication import FindingDeduplicator
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.inventory.snapshot_engine import SnapshotEngine
from vstacklens.application.artifact_safety import ArtifactScanFinding, scan_artifacts, scoped_scan_receipts
from vstacklens.application.engineering_diagnostics import write_engineering_diagnostics
from vstacklens.application.logging_config import get_logger
from vstacklens.reports.context_builder import ReportContextBuilder
from vstacklens.reports.exporter import ReportExportEngine
from vstacklens.reports.history_compare import HistoryComparisonBuilder
from vstacklens.reports.html_package import HtmlReportPackageBuilder
from vstacklens.reports.pdf_report import PdfReportEngine
from vstacklens.reports.report_model import ReportDataFactory
from vstacklens.reports.run_compare import RunComparisonBuilder
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.registry import RuleRegistry
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema import RuleDefinition
from vstacklens.rules.schema_validator import SchemaValidator


ProgressCallback = Callable[[str, int], None]
CancelCallback = Callable[[], bool]
DEFAULT_REPORT_TITLE = "VStackLens VMware 虚拟化健康评估报告"
LOGGER = get_logger(__name__)


def _log_delivery_failure(stage: str, exc: Exception, secrets: tuple[str, ...]) -> None:
    LOGGER.error('报告交付失败 阶段=%s 异常类型=%s 原因=%s', stage, type(exc).__name__,
                 redact_sensitive(exc, *secrets))


class RunnerCancelledError(RuntimeError):
    pass


@dataclass(slots=True)
class InspectionRunPaths:
    report_dir: Path
    html_out: Path | None = None
    docx_out: Path | None = None
    pdf_out: Path | None = None


@dataclass(slots=True)
class InspectionRunRequest:
    db_path: Path
    rulepack_path: Path
    report_dir: Path
    report_title: str | None = None
    document_title: str | None = field(default=None, kw_only=True)
    customer_name: str | None = None
    site_name: str | None = None
    zip_report: bool = False
    previous_run_id: str | None = None
    compare_latest: bool = False
    html_out: Path | None = None
    docx_out: Path | None = None
    pdf_out: Path | None = None
    environment_id: str | None = None


@dataclass(slots=True)
class VCenterRunRequest(InspectionRunRequest):
    vcenter: str = ""
    username: str = ""
    password: str = field(default="", repr=False)
    port: int = 443
    ssl_no_verify: bool = field(default_factory=lambda: not tls_policy.verify_peer_certificate())
    execution_owner: str | None = None
    identity_validator: Callable[[str], None] | None = field(default=None, repr=False)
    known_secrets: tuple[str, ...] = field(default=(), repr=False)


@dataclass(slots=True)
class MockRunRequest(InspectionRunRequest):
    fixture_path: Path = Path()
    vcenter: str = "mock-vcenter.local"


@dataclass(slots=True)
class RunnerResult:
    run_id: str
    report_path: Path
    report_dir: Path
    zip_path: Path | None
    docx_path: Path | None = None
    docx_error: str | None = None
    pdf_path: Path | None = None
    pdf_error: str | None = None
    html_error: str | None = None
    delivery_error: str | None = None
    connection_failed: bool = False
    partial: bool = False
    partial_reason: str = ""




class InspectionRunner:
    def __init__(self, *, collector_factory=None):
        self.collector_factory = collector_factory
    def load_registry(self, rulepack: Path) -> RuleRegistry:
        loader = RulePackLoader()
        validator = SchemaValidator()
        raw_rules = loader.load_raw(rulepack)
        rules = [validator.validate_rule(raw) for raw in raw_rules]
        registry = RuleRegistry()
        registry.register(rules)
        return registry

    def connection_failure_inventory(
        self,
        vcenter_host: str,
        error: str,
        diagnostics: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "objects": [
                {
                    "object_type": "vCenter",
                    "object_key": vcenter_host,
                    "object_name": vcenter_host,
                    "object_path": vcenter_host,
                    "properties": {
                        "asset_location": "vCenter 根对象",
                        "connected": False,
                        "connection_error": error,
                        **(diagnostics or {}),
                    },
                }
            ]
        }

    def previous_run_for_args(
        self,
        conn: Any,
        previous_run_id: str | None,
        compare_latest: bool,
        current_run_id: str,
    ) -> str | None:
        if previous_run_id:
            # 显式指定的上一轮巡检也必须属于同一个 vCenter 环境，否则视为没有可比历史。
            return previous_run_id if self._same_vcenter_environment(conn, previous_run_id, current_run_id) else None
        if compare_latest:
            return RunComparisonBuilder().latest_successful_previous_run(conn, current_run_id)
        return None

    def _same_vcenter_environment(self, conn: Any, left_run_id: str, right_run_id: str) -> bool:
        rows = conn.execute(
            "SELECT run_id, vcenter_id FROM inspection_runs WHERE run_id IN (?, ?)",
            (left_run_id, right_run_id),
        ).fetchall()
        mapping = {row["run_id"]: str(row["vcenter_id"] or "") for row in rows}
        left = mapping.get(left_run_id)
        right = mapping.get(right_run_id)
        if not left or not right:
            return False
        return left == right

    def run_mock(self, request: MockRunRequest, progress: ProgressCallback | None = None) -> RunnerResult:
        db = Path(request.db_path)
        init_db(db)
        registry = self.load_registry(Path(request.rulepack_path))
        plan = CollectionPlanner().build(registry.executable_rules)
        with connect(db) as conn:
            customer_id, site_id, vcenter_id = ensure_default_scope(
                conn,
                request.vcenter,
                customer_name=request.customer_name,
                site_name=request.site_name,
                environment_id=request.environment_id,
            )
            from vstacklens.application.report_names import freeze_identity

            run_id = insert_run(conn, customer_id, site_id, vcenter_id, "manual")
            title = freeze_identity(
                conn, run_id, request.customer_name, request.report_title, document_title=request.document_title,
                report_root=request.report_dir.parent if '{run_id}' in str(request.report_dir) else request.report_dir,
            )
            request = replace(request, report_title=title)
            run = RunContext(run_id=run_id, customer_id=customer_id, site_id=site_id, vcenter_id=vcenter_id, db_path=db)
            stage = "loading_rules"
            upstream_progress = progress

            def track_progress(observed_stage: str, percent: int) -> None:
                nonlocal stage
                if not observed_stage.startswith('run_id:'):
                    stage = observed_stage
                if upstream_progress:
                    upstream_progress(observed_stage, percent)

            progress = track_progress
            try:
                if progress:
                    progress(f"run_id:{run_id}", 0)
                self._set_stage(conn, run_id, "loading_rules", 5, progress)
                self._set_stage(conn, run_id, "validating_rules", 10, progress)
                self._set_stage(conn, run_id, "planning_collection", 15, progress)
                self._set_stage(conn, run_id, "prechecking", 18, progress)
                self._set_stage(conn, run_id, "collecting", 20, progress)
                raw = MockCollector(Path(request.fixture_path)).collect(run, plan)
                return self.run_pipeline(
                    conn,
                    db,
                    run,
                    site_id,
                    raw,
                    registry.executable_rules,
                    registry.rules,
                    self._run_paths(request, run_id),
                    report_title=request.report_title,
                    zip_report=request.zip_report,
                    previous_run_id=request.previous_run_id,
                    progress=progress,
                )
            except Exception as exc:
                update_run(conn, run_id, "failed", stage, 100, str(exc)[:1000])
                if progress:
                    progress("failed", 100)
                raise

    def run_vcenter(
        self,
        request: VCenterRunRequest,
        progress: ProgressCallback | None = None,
        cancel_requested: CancelCallback | None = None,
    ) -> RunnerResult:
        from vstacklens.application.execution_guard import execution_lease
        endpoint = normalize_vcenter_address(request.vcenter, request.port)
        def pipeline_progress(stage: str, percent: int) -> None:
            if progress and stage not in {"success", "partial", "delivery_failed", "connection_failed"}:
                progress(stage, percent)
        with execution_lease(request.db_path, request.environment_id, endpoint.host, endpoint.port, request.execution_owner):
            result = self._run_vcenter_impl(request, pipeline_progress if progress else None, cancel_requested)
        # Emit completion only after the transaction and execution lease have closed.
        if progress:
            stage = ("connection_failed" if result.connection_failed else
                     "delivery_failed" if any((result.html_error, result.docx_error, result.pdf_error, result.delivery_error)) else
                     "partial" if result.partial else "success")
            progress(stage, 100)
        return result

    def _run_vcenter_impl(
        self,
        request: VCenterRunRequest,
        progress: ProgressCallback | None = None,
        cancel_requested: CancelCallback | None = None,
    ) -> RunnerResult:
        db = Path(request.db_path)
        init_db(db)
        registry = self.load_registry(Path(request.rulepack_path))
        plan = CollectionPlanner().build(registry.executable_rules)
        endpoint = normalize_vcenter_address(request.vcenter, request.port)
        with connect(db) as conn:
            customer_id, site_id, vcenter_id = ensure_default_scope(
                conn,
                endpoint.host,
                request.username,
                customer_name=request.customer_name,
                site_name=request.site_name,
                environment_id=request.environment_id,
                port=endpoint.port,
            )
            from vstacklens.application.report_names import freeze_identity

            run_id = insert_run(conn, customer_id, site_id, vcenter_id, "manual")
            title = freeze_identity(
                conn, run_id, request.customer_name, request.report_title, document_title=request.document_title,
                report_root=request.report_dir.parent if '{run_id}' in str(request.report_dir) else request.report_dir,
            )
            request = replace(request, report_title=title)
            run = RunContext(run_id=run_id, customer_id=customer_id, site_id=site_id, vcenter_id=vcenter_id, db_path=db)
            stage = "loading_rules"
            upstream_progress = progress

            def track_progress(observed_stage: str, percent: int) -> None:
                nonlocal stage
                if not observed_stage.startswith('run_id:'):
                    stage = observed_stage
                if upstream_progress:
                    upstream_progress(observed_stage, percent)

            progress = track_progress
            try:
                self._raise_if_cancelled(conn, run_id, progress, cancel_requested)
                if progress:
                    progress(f"run_id:{run_id}", 0)
                self._set_stage(conn, run_id, "loading_rules", 5, progress, cancel_requested)
                self._set_stage(conn, run_id, "validating_rules", 10, progress, cancel_requested)
                self._set_stage(conn, run_id, "planning_collection", 15, progress, cancel_requested)
                self._set_stage(conn, run_id, "prechecking", 18, progress, cancel_requested)
                port_probe = ProbeResult("skipped", "SDK 连接检测已启动，端口检测将在失败诊断时执行。")
                collector_args = (endpoint.host, request.username, request.password, endpoint.port, tls_policy.verify_peer_certificate())
                if self.collector_factory is not None:
                    collector = self.collector_factory(*collector_args)
                else:
                    from vstacklens.application.collection_settings import CollectionSettings
                    settings = CollectionSettings.load()
                    collector = PyVmomiCollector(
                        *collector_args, timeout=settings.request_timeout, retry_attempts=settings.retry_attempts,
                        cancel_requested=cancel_requested,
                    )
                if request.identity_validator:
                    collector.identity_validator = request.identity_validator
                security_warnings: list[str] = []
                try:
                    self._raise_if_cancelled(conn, run_id, progress, cancel_requested)
                    collector.precheck()
                except Exception as exc:  # noqa: BLE001 - connection failure remains a customer report finding.
                    from vstacklens.application.execution_guard import TargetIdentityError
                    if isinstance(exc, (TargetIdentityError, RunnerCancelledError)):
                        raise
                    raw, executable_rules = self._connection_failure_after_sdk_failure(
                        request, registry, endpoint.host, endpoint.port, port_probe, exc,
                    )
                    previous_run_id = self.previous_run_for_args(
                        conn, request.previous_run_id, request.compare_latest, run_id
                    )
                    return self.run_pipeline(
                        conn, db, run, site_id, raw, executable_rules, registry.rules,
                        self._run_paths(request, run_id), report_title=request.report_title,
                        zip_report=request.zip_report, previous_run_id=previous_run_id,
                        progress=progress, cancel_requested=cancel_requested,
                        secrets=(request.password, *request.known_secrets),
                    )
                self._set_stage(conn, run_id, "collecting_environment", 20, progress, cancel_requested)
                if hasattr(collector, "cancel_requested"):
                    collector.cancel_requested = cancel_requested or (lambda: False)
                raw = self._collect_with_progress(collector, run, plan, progress)
                if raw.get('collection_status') == 'cancelled':
                    raise RunnerCancelledError('采集已取消，未将部分数据标记为完成。')
                if request.identity_validator:
                    centers = [obj for obj in raw.get("objects", []) if obj.get("object_type") == "vCenter"]
                    request.identity_validator(str(centers[0].get("object_key") or "") if len(centers) == 1 else "")
                self._raise_if_cancelled(conn, run_id, progress, cancel_requested)
                raw = merge_vcenter_diagnostics(
                    raw,
                    diagnostic_properties(
                        mode="sdk",
                        port=ProbeResult("success", f"{endpoint.host}:{endpoint.port} 已通过 SDK 连接。"),
                        sdk=ProbeResult("success", "已通过 vSphere SDK 完成连接检测。"),
                        security_warnings=security_warnings,
                    ),
                )
                previous_run_id = self.previous_run_for_args(
                    conn, request.previous_run_id, request.compare_latest, run_id
                )
                return self.run_pipeline(
                    conn,
                    db,
                    run,
                    site_id,
                    raw,
                    registry.executable_rules,
                    registry.rules,
                    self._run_paths(request, run_id),
                    report_title=request.report_title,
                    zip_report=request.zip_report,
                    previous_run_id=previous_run_id,
                    progress=progress,
                    cancel_requested=cancel_requested,
                    secrets=(request.password, *request.known_secrets),
                )
            except RunnerCancelledError as exc:
                percent_row = conn.execute(
                    "SELECT progress_percent FROM inspection_runs WHERE run_id = ?", (run_id,)
                ).fetchone()
                update_run(conn, run_id, "cancelled", "cancelled", min(int(percent_row[0] or 0), 99), str(exc))
                conn.execute(
                    "UPDATE reports SET report_status = 'cancelled', generated_at = NULL, error_message = ? "
                    "WHERE run_id = ? AND report_status IN ('success', 'pending')",
                    ("任务已取消，未完成交付确认。", run_id),
                )
                conn.commit()
                raise
            except Exception as exc:
                state = "cancelled" if isinstance(exc, RunnerCancelledError) else "failed"
                reason = redact_sensitive(exc, request.password, *request.known_secrets)[:1000]
                LOGGER.error('巡检失败 阶段=%s 异常类型=%s 原因=%s', stage, type(exc).__name__, reason)
                update_run(conn, run_id, state, stage, 100, reason)
                conn.execute(
                    "UPDATE reports SET report_status = 'failed', generated_at = NULL, error_message = ? "
                    "WHERE run_id = ? AND report_status IN ('success', 'pending')",
                    ("任务异常结束，未完成交付确认。", run_id),
                )
                conn.commit()  # Preserve the attempted task; failed runs are not trusted completed inspections.
                if progress:
                    progress("failed", 100)
                raise

    def _connection_failure_after_sdk_failure(
        self,
        request: VCenterRunRequest,
        registry: RuleRegistry,
        vcenter_host: str,
        port: int,
        port_probe: ProbeResult,
        sdk_error: Exception,
    ) -> tuple[dict[str, Any], list[RuleDefinition]]:
        if port_probe.status == "skipped":
            port_probe = socket_probe(vcenter_host, port)
        secrets = (request.password, *request.known_secrets)
        diagnosis = classify_connection_failure(sdk_error, vcenter_host, port, secrets=secrets)
        safe_port = {key: redact_diagnostic_credentials(value, *secrets)
                     for key, value in port_probe.as_dict().items()}
        diagnosis['port_probe'] = safe_port
        sdk_probe = ProbeResult("failed", diagnosis['message'], diagnosis['detail'])
        diagnostics = diagnostic_properties(mode="connection_failed", port=port_probe, sdk=sdk_probe)
        diagnostics['connection_diagnostics'].update(diagnosis)
        diagnostics['connection_diagnostics']['port'] = safe_port
        log_connection_failure(diagnosis)
        raw = self.connection_failure_inventory(vcenter_host, sdk_probe.message, diagnostics)
        from vstacklens.collection.diagnostics import exception_details
        raw["collection_diagnostics"] = [exception_details(sdk_error, secrets=secrets, context="vCenter SDK precheck")]
        connection_rule = [rule for rule in registry.rules if rule.rule_id == "VSL-VC-001"]
        return raw, connection_rule

    @scoped_scan_receipts
    def run_pipeline(
        self,
        conn: Any,
        db: Path,
        run: RunContext,
        site_id: str,
        raw: dict[str, Any],
        executable_rules: list[RuleDefinition],
        catalog_rules: list[RuleDefinition],
        paths: InspectionRunPaths,
        report_title: str | None = None,
        zip_report: bool = False,
        previous_run_id: str | None = None,
        progress: ProgressCallback | None = None,
        cancel_requested: CancelCallback | None = None,
        secrets: tuple[str, ...] = (),
    ) -> RunnerResult:
        if secrets:
            raw = self._redact_inventory(raw, secrets)
        if raw.get('collection_status') == 'cancelled':
            raise RunnerCancelledError('采集已取消，未将部分数据标记为完成。')
        from vstacklens.application.collection_quality import assess_collection_quality
        quality = assess_collection_quality(raw)
        if quality['state'] == 'partial':
            center = next((item for item in raw.get('objects', []) if item.get('object_type') == 'vCenter'), None)
            if center is not None:
                center.setdefault('properties', {})['collection_quality'] = quality
        self._set_stage(conn, run.run_id, "normalizing", 60, progress, cancel_requested)
        inventory = InventoryNormalizer().normalize(raw)
        self._set_stage(conn, run.run_id, "snapshotting", 62, progress, cancel_requested)
        self._atomic_stage(conn, "snapshot_inventory", lambda: SnapshotEngine().write_snapshot(conn, run, inventory))
        for rule in catalog_rules:
            insert_rule(conn, rule)
        self._set_stage(conn, run.run_id, "executing_rules", 70, progress, cancel_requested)
        results = RuleExecutor().execute(run, inventory, executable_rules)
        for result in results:
            insert_rule_result(conn, result)
        self._set_stage(conn, run.run_id, "building_findings", 80, progress, cancel_requested)
        self._atomic_stage(conn, 'finding_deduplication',
            lambda: FindingDeduplicator().upsert_findings(conn, site_id, results))
        self._set_stage(conn, run.run_id, "scoring", 82, progress, cancel_requested)
        finalize_run_summary(conn, run.run_id)
        self._set_stage(conn, run.run_id, "reporting", 90, progress, cancel_requested)

        from vstacklens.application.report_memory import check_report_memory
        memory = check_report_memory(conn, run.run_id)
        if memory['status'] == 'insufficient':
            raise MemoryError('可用内存不足，暂无法生成报告；请关闭其他程序后重试。')
        if memory['status'] == 'unknown':
            LOGGER.warning('无法读取可用内存，报告生成前内存检查未完成。')

        center = next((item for item in raw.get('objects', []) if item.get('object_type') == 'vCenter'), {})
        properties = center.get('properties') or {}
        if properties.get('collection_mode') == 'connection_failed':
            return self._publish_connection_diagnostic(conn, run, site_id, paths, properties,
                                                       progress=progress, cancel_requested=cancel_requested,
                                                       secrets=secrets)

        from vstacklens.reports.document_output import prepare_customer_names
        prepare_customer_names()
        report_context = self._build_report_context(conn, run.run_id, previous_run_id,
                                                    project_current=quality['state'] != 'partial')
        report_data = ReportDataFactory().from_context(report_context)
        from vstacklens.application.report_names import read_identity

        identity = read_identity(report_context.get("run", {}).get("asset_summary_json"))
        display_name = identity["report_name"] if identity else (report_title or "").strip() or DEFAULT_REPORT_TITLE
        if not identity:
            report_data.report_info.report_title = display_name
        index_path = paths.report_dir / "index.html"
        zip_path: Path | None = None
        html_error: str | None = None
        try:
            index_path, zip_path = HtmlReportPackageBuilder().render(report_data, report_context, paths.report_dir,
                zip_package=zip_report, secrets=secrets)
            paths = replace(paths, report_dir=index_path.parent)
            insert_report(
                conn,
                run.run_id,
                run.customer_id,
                site_id,
                run.vcenter_id,
                str(index_path),
                "pending",
                report_type="html_package",
                report_name=display_name,
            )
        except RunnerCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - each customer format is attempted independently.
            _log_delivery_failure('HTML', exc, secrets)
            html_error = f"HTML 报告生成失败：{redact_sensitive(exc, *secrets)}"
            insert_report(
                conn,
                run.run_id,
                run.customer_id,
                site_id,
                run.vcenter_id,
                str(index_path),
                "failed",
                error=html_error,
                report_type="html_package",
                report_name=display_name,
            )
        if zip_path:
            insert_report(
                conn,
                run.run_id,
                run.customer_id,
                site_id,
                run.vcenter_id,
                str(zip_path),
                "pending",
                report_type="zip",
                report_name="VStackLens Zip Report Package",
            )
        self._set_stage(conn, run.run_id, "reporting_json", 92, progress, cancel_requested)
        json_path = paths.report_dir.parent / f"{paths.report_dir.name}_inspection_result.json"
        from vstacklens.application.artifact_publish import staged_file
        json_error: str | None = None
        try:
            with staged_file(json_path, secrets=secrets) as staged_json:
                report_data.write_json(staged_json)
        except RunnerCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - one internal export cannot discard other safe formats.
            _log_delivery_failure('完整结果', exc, secrets)
            json_error = f"完整结果交付失败：{redact_sensitive(exc, *secrets)}"
        insert_report(conn, run.run_id, run.customer_id, site_id, run.vcenter_id, str(json_path),
            'failed' if json_error else 'pending', error=json_error, report_type='json',
            report_name='Inspection Result JSON')
        docx_path: Path | None = None
        docx_error: str | None = None
        pdf_path: Path | None = None
        pdf_error: str | None = None
        prepared_pdf = None
        with ExitStack() as format_stack:
            if paths.docx_out:
                self._set_stage(conn, run.run_id, "reporting_word", 93, progress, cancel_requested)
                try:
                    # Once Word has rendered its document and is waiting for
                    # native TOC pagination, PDF can be prepared privately.
                    # It is not published until the usual PDF stage and its
                    # cancellation check have both been reached.
                    overlap = (paths.pdf_out and not report_data.product_modules
                               and os.environ.get('VSTACKLENS_WORD_TOC_MODE') != 'disabled')
                    if overlap:
                        from vstacklens.application.report_overlap import has_overlap_memory
                        from vstacklens.reports.word_toc import word_executable
                        overlap = has_overlap_memory(memory) and word_executable() is not None
                    job = None
                    if overlap:
                        from vstacklens.application.report_overlap import prepare_pdf_during_word
                        job = format_stack.enter_context(prepare_pdf_during_word(
                            lambda: ReportExportEngine().render(report_data, paths.docx_out, secrets=secrets),
                            lambda target: PdfReportEngine().render(report_data, target, report_context=report_context,
                                                                    secrets=secrets),
                            paths.pdf_out))
                    if job is None:
                        rendered_path, report_type, report_name = ReportExportEngine().render(report_data, paths.docx_out,
                            secrets=secrets)
                    else:
                        word_future, prepared_pdf = job
                        rendered_path, report_type, report_name = word_future.result()
                    docx_path = rendered_path
                    insert_report(conn, run.run_id, run.customer_id, site_id, run.vcenter_id, str(rendered_path),
                        'pending', report_type=report_type, report_name=display_name)
                except RunnerCancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - preserve optional delivery failure without losing other formats.
                    _log_delivery_failure('Word', exc, secrets)
                    docx_error = f"Word 报告生成失败：{redact_sensitive(exc, *secrets)}"
                    insert_report(
                        conn,
                        run.run_id,
                        run.customer_id,
                        site_id,
                        run.vcenter_id,
                        str(paths.docx_out),
                        "failed",
                        error=docx_error,
                        report_type="docx",
                        report_name=display_name,
                    )
            if paths.pdf_out:
                self._set_stage(conn, run.run_id, "reporting_pdf", 95, progress, cancel_requested)
                try:
                    if prepared_pdf is not None and prepared_pdf.attempted:
                        pdf_path = prepared_pdf.publish(paths.pdf_out, secrets=secrets)
                    else:
                        pdf_path = PdfReportEngine().render(report_data, paths.pdf_out, report_context=report_context,
                            secrets=secrets)
                    insert_report(
                        conn,
                        run.run_id,
                        run.customer_id,
                        site_id,
                        run.vcenter_id,
                        str(pdf_path),
                        "pending",
                        report_type="pdf",
                        report_name=display_name,
                    )
                except RunnerCancelledError:
                    raise
                except Exception as exc:  # noqa: BLE001 - preserve optional delivery failure without losing other formats.
                    _log_delivery_failure('PDF', exc, secrets)
                    pdf_error = f"PDF 报告生成失败：{redact_sensitive(exc, *secrets)}"
                    insert_report(
                        conn,
                        run.run_id,
                        run.customer_id,
                        site_id,
                        run.vcenter_id,
                        str(paths.pdf_out),
                        "failed",
                        error=pdf_error,
                        report_type="pdf",
                        report_name=display_name,
                    )
        payload_path = paths.report_dir / "data" / "customer_report_payload.json"
        engineering_path = paths.report_dir / "engineering_diagnostics.md"
        internal_errors = [json_error] if json_error else []
        diagnostic_path: Path | None = None
        diagnostics = list(raw.get("collection_diagnostics") or [])
        if raw.get("collection_metrics"):
            from vstacklens.application.logging_config import get_logger
            metrics = raw["collection_metrics"]
            diagnostics.append({"context": "collection_metrics", "collection_metrics": metrics})
            get_logger(__name__).info("标准巡检采集统计 %s %s", run.run_id, json.dumps(metrics, ensure_ascii=False))
        if diagnostics:
            try:
                diagnostic_path = paths.report_dir / "collection_diagnostics.json"
                with staged_file(diagnostic_path, secrets=secrets) as staged_diagnostic:
                    staged_diagnostic.write_text(json.dumps(diagnostics, ensure_ascii=False, indent=2), encoding="utf-8")
            except RunnerCancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - retain all other delivery results.
                _log_delivery_failure('采集诊断', exc, secrets)
                diagnostic_path = None
                internal_errors.append(f"采集诊断交付失败：{redact_sensitive(exc, *secrets)}")
        # Roles are assigned to these exact outputs, never inferred from a JSON
        # suffix or directory name. Customer payload and the ZIP remain customer.
        scan_paths = [] if html_error else [index_path, payload_path]
        engineering_paths = {json_path}
        if not json_error:
            scan_paths.append(json_path)
        if diagnostic_path:
            scan_paths.append(diagnostic_path)
            engineering_paths.add(diagnostic_path)
        if zip_path:
            scan_paths.append(zip_path)
        if docx_path:
            scan_paths.append(docx_path)
        if pdf_path:
            scan_paths.append(pdf_path)
        self._set_stage(conn, run.run_id, "scanning_reports", 97, progress, cancel_requested)
        try:
            artifact_findings = scan_artifacts(scan_paths, engineering_paths=engineering_paths, secrets=secrets, customer_copy=False)
        except RunnerCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - scanner failure never means that any scheduled output is safe.
            _log_delivery_failure('安全扫描', exc, secrets)
            artifact_findings = [ArtifactScanFinding(path, f"无法扫描：{type(exc).__name__}") for path in scan_paths]
        html_scan_error = self._scan_error(artifact_findings,
            [index_path, payload_path, *([zip_path] if zip_path else [])], 'HTML')
        word_scan_error = self._scan_error(artifact_findings, [docx_path] if docx_path else [], "Word")
        pdf_scan_error = self._scan_error(artifact_findings, [pdf_path] if pdf_path else [], "PDF")
        json_scan_error = self._scan_error(artifact_findings, [json_path], "完整结果")
        diagnostic_scan_error = self._scan_error(artifact_findings, [diagnostic_path] if diagnostic_path else [],
            '采集诊断')
        for failure in (html_scan_error, word_scan_error, pdf_scan_error, json_scan_error, diagnostic_scan_error):
            if failure:
                LOGGER.warning('报告安全扫描阻断：%s', failure)
        if html_scan_error:
            html_error = html_scan_error
            self._fail_report_scan(conn, run.run_id, "html_package", html_scan_error)
            if zip_path:
                self._fail_report_scan(conn, run.run_id, "zip", html_scan_error)
                zip_path = None
        if word_scan_error:
            docx_error, docx_path = word_scan_error, None
            self._fail_report_scan(conn, run.run_id, "docx", word_scan_error)
        if pdf_scan_error:
            pdf_error, pdf_path = pdf_scan_error, None
            self._fail_report_scan(conn, run.run_id, "pdf", pdf_scan_error)
        if json_scan_error:
            internal_errors.append(json_scan_error)
            self._fail_report_scan(conn, run.run_id, "json", json_scan_error)
        if diagnostic_scan_error:
            internal_errors.append(diagnostic_scan_error)
        self._set_stage(conn, run.run_id, "registering_reports", 98, progress, cancel_requested)
        engineering_error: str | None = None
        try:
            with staged_file(engineering_path, secrets=secrets) as staged_engineering:
                write_engineering_diagnostics(
                    staged_engineering,
                    run_id=run.run_id,
                    vcenter=str(report_context.get("environment_info", {}).get("vcenter_address") or ""),
                    customer_name=str(report_context.get("customer_info", {}).get("customer_name") or ""),
                    site_name=str(report_context.get("customer_info", {}).get("site_name") or ""),
                    report_dir=paths.report_dir,
                    db_path=db,
                    report_context=report_context,
                    report_paths={
                        "HTML": index_path if not html_error else None,
                        "Word": docx_path,
                        "PDF": pdf_path,
                        "JSON": json_path if not json_error and not json_scan_error else None,
                        "客户载荷": payload_path if not html_error else None,
                    },
                    artifact_findings=artifact_findings,
                    secrets=secrets,
                )
        except RunnerCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - final diagnostics must also pass the internal safety gate.
            _log_delivery_failure('工程诊断', exc, secrets)
            engineering_error = f"工程诊断交付失败：{redact_sensitive(exc, *secrets)}"
            internal_errors.append(engineering_error)
        insert_report(
            conn,
            run.run_id,
            run.customer_id,
            site_id,
            run.vcenter_id,
            str(engineering_path),
            "failed" if engineering_error else "pending",
            error=engineering_error,
            report_type="engineering_diagnostics",
            report_name="Engineering Diagnostics Markdown",
        )
        self._set_stage(conn, run.run_id, "finalizing", 99, progress, cancel_requested)
        delivery_errors = [message for message in (html_error, docx_error, pdf_error, *internal_errors) if message]
        from vstacklens.application.report_regeneration import remember_report_source
        remember_report_source(conn, report_data)
        now = utc_now_iso()
        conn.execute("UPDATE reports SET report_status='success', generated_at=?, updated_at=? "
                     "WHERE run_id=? AND report_status='pending'", (now, now, run.run_id))
        final_state = 'failed' if delivery_errors else quality['state'] if quality['state'] == 'partial' else 'success'
        final_stage = 'delivery_failed' if delivery_errors else final_state
        update_run(conn, run.run_id, final_state, final_stage, 100,
                   '；'.join(delivery_errors)[:1000] if delivery_errors else quality['reason'] or None)
        conn.commit()
        if progress:
            progress(final_stage, 100)
        return RunnerResult(
            run_id=run.run_id,
            partial=quality['state'] == 'partial', partial_reason=quality['reason'],
            report_path=index_path if not html_error else paths.report_dir / "blocked-customer-report",
            report_dir=paths.report_dir,
            zip_path=zip_path,
            docx_path=docx_path,
            docx_error=docx_error,
            pdf_path=pdf_path,
            pdf_error=pdf_error,
            html_error=html_error,
            delivery_error="；".join(internal_errors) if internal_errors else None,
        )

    def _publish_connection_diagnostic(self, conn, run, site_id, paths, properties, *, progress, cancel_requested, secrets):
        """Publish only a scanned HTML diagnosis when no inventory was collected."""
        from html import escape
        from vstacklens.application.artifact_publish import staged_report
        from vstacklens.application.artifact_safety import ensure_artifacts_safe
        diagnostic = properties.get('connection_diagnostics') or {}
        self._raise_if_cancelled(conn, run.run_id, progress, cancel_requested)
        report_dir = paths.report_dir
        index_path = report_dir / 'index.html'
        html_error = None
        try:
            from vstacklens.application.connection_diagnostic_html import publish_connection_html
            index_path=publish_connection_html(report_dir,diagnostic,secrets=secrets)
            report_dir=index_path.parent
        except RunnerCancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - unsafe or failed output is never delivered.
            _log_delivery_failure('连接诊断 HTML', exc, secrets)
            html_error = f'HTML 连接诊断报告生成失败：{redact_sensitive(exc, *secrets)}'
        insert_report(conn, run.run_id, run.customer_id, site_id, run.vcenter_id,
                      str(index_path), 'failed' if html_error else 'success', error=html_error,
                      report_type='html_package', report_name='vCenter 连接诊断')
        self._raise_if_cancelled(conn, run.run_id, progress, cancel_requested)
        reason = str(diagnostic.get('message') or '连接 vCenter 未成功。')
        if html_error:
            reason += '；' + html_error
        update_run(conn, run.run_id, 'failed', 'connection_failed', 100, reason[:1000])
        conn.commit()
        if progress:
            progress('connection_failed', 100)
        return RunnerResult(run_id=run.run_id,
            report_path=index_path if not html_error else report_dir / 'blocked-customer-report',
            report_dir=report_dir, zip_path=None, html_error=html_error, connection_failed=True)

    @staticmethod
    def _scan_error(findings: list[Any], paths: list[Path], label: str) -> str | None:
        selected = {path.resolve() for path in paths}
        reasons = sorted({item.reason for item in findings if item.path.resolve() in selected})
        return f"{label} 交付扫描未通过：" + "；".join(reasons) if reasons else None

    @staticmethod
    def _fail_report_scan(conn: Any, run_id: str, report_type: str, error: str) -> None:
        conn.execute(
            "UPDATE reports SET report_status = 'failed', error_message = ?, generated_at = NULL, updated_at = ? WHERE run_id = ? AND report_type = ?",
            (error, utc_now_iso(), run_id, report_type),
        )

    def _build_report_context(self, conn: Any, run_id: str, previous_run_id: str | None,
                              *, project_current: bool = True) -> dict[str, Any]:
        actual_run = dict(conn.execute("SELECT * FROM inspection_runs WHERE run_id = ?", (run_id,)).fetchone())
        if not project_current:
            # A partially collected run is never projected into the successful
            # history used by the report or the application's trend views.
            context = ReportContextBuilder().build(conn, run_id, comparison=None)
            if previous_run_id:
                context['history_comparison'] = HistoryComparisonBuilder().build(conn, previous_run_id, run_id)
            context['run'] = actual_run
            return context
        # Project the current run as complete for report-only history comparison.
        # A TEMP view avoids holding a write lock on the main database while the
        # comparatively expensive report context is being assembled.
        columns = [row[1] for row in conn.execute('PRAGMA main.table_info(inspection_runs)')]
        quoted_id = "'" + run_id.replace("'", "''") + "'"
        selected = [
            f"CASE WHEN run_id = {quoted_id} THEN 'success' ELSE run_status END AS run_status"
            if name == 'run_status' else '"' + name.replace('"', '""') + '"'
            for name in columns
        ]
        conn.execute('CREATE TEMP VIEW inspection_runs AS SELECT ' + ', '.join(selected) + ' FROM main.inspection_runs')
        try:
            comparison = RunComparisonBuilder().build(conn, previous_run_id, run_id) if previous_run_id else None
            context = ReportContextBuilder().build(conn, run_id, comparison=comparison)
            if previous_run_id:
                context["history_comparison"] = HistoryComparisonBuilder().build(conn, previous_run_id, run_id)
        finally:
            conn.execute('DROP VIEW temp.inspection_runs')
        context["run"] = actual_run
        if comparison:
            comparison["current_run"] = actual_run.copy()
        return context

    @staticmethod
    def _redact_inventory(value, secrets):
        from vstacklens.application.artifact_safety import redact_record_credentials
        return redact_record_credentials(value, *secrets)

    def _atomic_stage(self, conn: Any, name: str, operation: Callable[[], Any]) -> Any:
        savepoint = f"sp_{name}"
        conn.execute(f"SAVEPOINT {savepoint}")
        try:
            result = operation()
        except Exception:
            conn.execute(f"ROLLBACK TO {savepoint}")
            conn.execute(f"RELEASE {savepoint}")
            raise
        conn.execute(f"RELEASE {savepoint}")
        return result

    def _set_stage(
        self,
        conn: Any,
        run_id: str,
        stage: str,
        percent: int,
        progress: ProgressCallback | None = None,
        cancel_requested: CancelCallback | None = None,
    ) -> None:
        self._raise_if_cancelled(conn, run_id, progress, cancel_requested)
        update_run(conn, run_id, "running", stage, percent)
        # Make the phase boundary visible and release SQLite's writer before
        # SDK calls, report rendering, scanning, and user callbacks.
        conn.commit()
        if progress:
            progress(stage, percent)
        self._raise_if_cancelled(conn, run_id, progress, cancel_requested)

    def _raise_if_cancelled(
        self,
        conn: Any,
        run_id: str,
        progress: ProgressCallback | None,
        cancel_requested: CancelCallback | None,
    ) -> None:
        if not cancel_requested or not cancel_requested():
            return
        row = conn.execute("SELECT progress_percent FROM inspection_runs WHERE run_id = ?", (run_id,)).fetchone()
        percent = min(int(row[0] or 0), 99)
        update_run(conn, run_id, "cancelled", "cancelled", percent, "巡检已取消。")
        if progress:
            progress("cancelled", percent)
        raise RunnerCancelledError("巡检已取消。")

    def _collect_with_progress(
        self,
        collector: Any,
        run: RunContext,
        plan: Any,
        progress: ProgressCallback | None,
    ) -> dict[str, Any]:
        try:
            accepts_progress = "progress" in inspect.signature(collector.collect).parameters
        except (TypeError, ValueError):
            accepts_progress = False
        if accepts_progress:
            return collector.collect(run, plan, progress=progress)
        return collector.collect(run, plan)

    def _run_paths(self, request: InspectionRunRequest, run_id: str) -> InspectionRunPaths:
        from vstacklens.application.report_names import is_report_name
        report_dir = self._resolve_report_dir(request.report_dir, run_id)
        if is_report_name(request.report_title):
            root = request.report_dir.parent if '{run_id}' in str(request.report_dir) else request.report_dir
            report_dir = root / request.report_title
            return InspectionRunPaths(
                report_dir=report_dir,
                html_out=report_dir / (request.report_title + '.html') if request.html_out else None,
                docx_out=report_dir / (request.report_title + '.docx') if request.docx_out else None,
                pdf_out=report_dir / (request.report_title + '.pdf') if request.pdf_out else None,
            )
        return InspectionRunPaths(
            report_dir=report_dir,
            html_out=self._resolve_report_path(request.html_out, run_id),
            docx_out=self._resolve_report_path(request.docx_out, run_id),
            pdf_out=self._resolve_report_path(request.pdf_out, run_id),
        )

    def _resolve_report_dir(self, report_dir: Path, run_id: str) -> Path:
        text = str(report_dir)
        if "{run_id}" in text:
            return Path(text.replace("{run_id}", run_id))
        return report_dir

    def _resolve_report_path(self, report_path: Path | None, run_id: str) -> Path | None:
        if report_path is None:
            return None
        text = str(report_path)
        if "{run_id}" in text:
            return Path(text.replace("{run_id}", run_id))
        return report_path
