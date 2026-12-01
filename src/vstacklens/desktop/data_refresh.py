"""Background reads for the desktop overview and its environment-scoped views."""
from __future__ import annotations

from concurrent.futures import CancelledError
from contextlib import closing
from dataclasses import dataclass, field, replace
from pathlib import Path
import json
import sqlite3
from typing import Any, TYPE_CHECKING
import inspect

from vstacklens.application.environment_groups import (
    EnvironmentGroup, read_environment_groups, select_environment_group,
)

from PySide6.QtCore import QThread, Signal

from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.logging_config import get_logger


if TYPE_CHECKING:
    from vstacklens.application.historical_view import HistoricalView


LOGGER = get_logger(__name__)


def _cache_writes(service):
    ordered = getattr(service, 'pending_caliber_writes', None)
    return ordered() if callable(ordered) else list(service._pending_disk_cache_writes.values())


class RefreshSourceChanged(Exception):
    """The frozen source proof changed; retry without publishing mixed data."""


class RetiredGroup(ValueError):
    """The requested key disappeared from this database's current group catalog."""

    def __init__(self, groups):
        super().__init__("所选环境组资料已变化，请重新选择环境")
        self.groups = tuple(groups)


def database_signature(path: Path) -> tuple[tuple[int, int], tuple[int, int]]:
    """Detect committed DB/WAL changes without treating an empty WAL as data."""
    def stat(candidate: Path, *, wal: bool = False) -> tuple[int, int]:
        try:
            info = candidate.stat()
        except FileNotFoundError:
            return (0, 0)
        except OSError:
            return (-1, -1)
        if wal and not info.st_size:
            return (0, 0)
        return (info.st_mtime_ns, info.st_size)

    return stat(path), stat(Path(str(path) + "-wal"), wal=True)


@dataclass(frozen=True, slots=True)
class DesktopRefreshRequest:
    db_path: Path
    report_root: Path
    compat_db_path: Path
    environment_id: str | None
    product_target_id: str | None
    baseline_run_id: str | None
    comparison_run_id: str | None
    db_signature: tuple[tuple[int, int], tuple[int, int]]
    compat_signature: tuple[tuple[int, int], tuple[int, int]]

    group_key: str | None = None
    browse_run_id: str | None = None

    @property
    def environment_scope(self) -> tuple:
        scope = (self.db_path, self.environment_id, self.product_target_id)
        return (*scope, self.group_key) if self.group_key is not None else scope

    @property
    def scope(self) -> tuple:
        scope = self.environment_scope
        return (*scope, self.browse_run_id) if self.browse_run_id is not None else scope


@dataclass(slots=True)
class DesktopRefreshResult:
    request: DesktopRefreshRequest
    dashboard: Any
    scoped_dashboard: Any
    history_rows: list[Any]
    report_items: list[Any]
    risk_items: list[Any]
    asset_items: list[Any]
    evidence_items: list[Any]
    history_comparison: Any
    archives: list[Any] = field(default_factory=list)
    archive_histories: dict[str, list[Any]] = field(default_factory=dict)
    asset_records: list[dict[str, Any]] = field(default_factory=list)
    report_formats: dict[str, dict[str, Path]] = field(default_factory=dict)
    report_metadata: dict[str, dict[str, Any]] = field(default_factory=dict)
    report_targets: dict[str, str] = field(default_factory=dict)
    products: dict[str, Any] = field(default_factory=dict)
    task_numbers: dict[str, str] = field(default_factory=dict)
    environment_has_runs: bool = False
    cache_writes: list[tuple] = field(default_factory=list)
    close_choice: str = 'ask'
    close_choice_error: bool = False
    home_view: dict[str, Any] = field(default_factory=dict)
    history_view: dict[str, Any] = field(default_factory=dict)
    environment_groups: tuple[EnvironmentGroup, ...] = ()
    active_group: EnvironmentGroup | None = None
    historical_view: HistoricalView | None = None
    browse_rejected: bool = False
    customer_risk_view: dict[str, Any] = field(default_factory=dict)
    _source_proof: tuple | None = field(default=None, repr=False, compare=False)


def _browse_source_proof(service):
    """A memory-only proof of the same rule and evidence inputs as the completed base view."""
    guard = getattr(service, "_fingerprint_guard", None)
    if guard is None:
        return None if callable(getattr(service, "begin_fingerprint_guard", None)) else ()
    if not isinstance(guard, dict) or not isinstance(guard.get("runs"), dict):
        return None
    if "version" not in guard or "rule_state" not in guard:
        return None
    entries = []
    for run_id, entry in guard["runs"].items():
        if not isinstance(entry, dict):
            return None
        fingerprint = entry.get("fingerprint")
        snapshots = entry.get("snapshots")
        if not isinstance(fingerprint, str) or not isinstance(snapshots, str):
            return None
        entries.append((run_id, fingerprint, snapshots))
    return tuple(guard["version"]), guard["rule_state"], tuple(sorted(entries))


class DesktopCaliberCacheWorker(QThread):
    """Publish immutable captured values; expensive JSON encoding stays in the child."""
    def __init__(self, writes, parent=None):
        super().__init__(parent)
        self.writes = writes

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        import multiprocessing
        from vstacklens.application.caliber_cache import cache_writer_process
        receiver = sender = process = None
        try:
            context = multiprocessing.get_context('spawn')
            receiver, sender = context.Pipe(duplex=False)
            process = context.Process(target=cache_writer_process, args=(receiver,), name='VStackLensCacheWriter')
            process.start()
            receiver.close()
            receiver = None
            for entry in self.writes:
                if self.isInterruptionRequested() or not process.is_alive():
                    break
                sender.send(entry)
            if process.is_alive():
                sender.send(None)
        except (OSError, EOFError, ValueError, RuntimeError) as exc:
            LOGGER.warning('Background cache writer unavailable: %s', type(exc).__name__)
        finally:
            if sender is not None:
                sender.close()
            if receiver is not None:
                receiver.close()
            if process is not None and process.pid is not None:
                process.join()
            self.writes = []


def _request_groups(request):
    groups = read_environment_groups(request.db_path) if request.db_path.is_file() else ()
    if request.product_target_id and request.group_key is None:
        return groups, None
    group = select_environment_group(groups, group_key=request.group_key, environment_id=request.environment_id)
    if request.group_key is not None:
        if group is None or group.key != request.group_key:
            raise RetiredGroup(groups)
        if request.environment_id and request.environment_id not in group.member_ids:
            # The address may still have a group after its previous representative moved.
            # Revalidate that representative from the fresh catalog using the retirement path.
            raise RetiredGroup(groups)
    if request.environment_id and group and request.environment_id not in group.member_ids:
        raise ValueError("所选档案与当前环境组不一致")
    return groups, group


def _reader_scope(reader, request, group):
    if group is None:
        return {"environment_id": request.environment_id} if request.environment_id else {}
    parameters = inspect.signature(reader).parameters
    if "environment_group" in parameters or any(p.kind == p.VAR_KEYWORD for p in parameters.values()):
        return {"environment_group": group, "environment_id": group.representative_id}
    # Legacy embedded readers only accept one real archive ID. Never retry an
    # unsupported explicit scope as a global read.
    if request.group_key is not None and len(group.member_ids) != 1:
        raise ValueError("当前数据读取入口不支持所选环境组")
    return {"environment_id": group.representative_id}


def _include_missing_standard_reports(service, request, rows, group, cancelled):
    """Retain missing, registered reports within the existing desktop scope."""
    from vstacklens.db.inspection_scope import NON_DIAGNOSTIC_RUN, run_scope
    from vstacklens.desktop.report_regeneration import FORMAT_LABELS

    if not request.db_path.is_file():
        return
    build_item = getattr(service, "_report_center_item", None)
    if not callable(build_item):
        return
    env_id = group.representative_id if group else request.environment_id
    predicate, parameters = run_scope(request.db_path, env_id, group)
    try:
        with closing(sqlite3.connect(request.db_path.as_uri() + "?mode=ro", uri=True)) as conn:
            ignored = set()
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name='report_center_ignored_items'").fetchone():
                ignored = {row[0] for row in conn.execute("SELECT path_key FROM report_center_ignored_items")}
            paths = conn.execute(
                f"""SELECT r.run_id, rep.report_type, rep.file_path FROM reports rep
                    JOIN inspection_runs r ON r.run_id=rep.run_id
                    WHERE ({predicate}) AND ({NON_DIAGNOSTIC_RUN})
                    AND rep.report_status='success' AND rep.file_path IS NOT NULL
                    AND rep.report_type IN ('html_package','docx','pdf')
                    ORDER BY COALESCE(r.finished_at,r.updated_at,r.created_at) DESC, r.run_id DESC,
                             COALESCE(rep.generated_at,rep.created_at) DESC""",
                parameters,
            )
            saved = {}
            for run_id, kind, raw_path in paths:
                if cancelled():
                    raise CancelledError()
                if len(saved) >= 80 and run_id not in saved:
                    break
                path = Path(raw_path)
                if str(path.parent.resolve()).casefold() not in ignored:
                    saved.setdefault(run_id, []).append((kind, path, path.is_file()))
    except sqlite3.Error:
        return

    displayed = {item.run_id for item in rows}
    fully_missing = {}
    missing_formats = {}
    for run_id, entries in saved.items():
        present = {kind for kind, _, exists in entries if exists}
        missing = {FORMAT_LABELS[kind] for kind, _, _ in entries if kind not in present}
        if missing and run_id in displayed:
            missing_formats[run_id] = "、".join(sorted(missing))
        if not present and run_id not in displayed:
            fully_missing[run_id] = entries[0][:2]
    for index, item in enumerate(rows):
        if item.run_id in missing_formats:
            rows[index] = replace(item, status=missing_formats[item.run_id] + " 文件缺失")
    if not fully_missing:
        return

    history_reader = service.list_report_history
    history = history_reader(
        request.db_path, limit=80, include_caliber=False, cancel_requested=cancelled,
        **_reader_scope(history_reader, request, group),
    )
    for item in history:
        if cancelled():
            raise CancelledError()
        if item.run_id in fully_missing:
            kind, path = fully_missing[item.run_id]
            missing = build_item(path, db_item=item, report_type=kind)
            if service._report_center_item_visible(missing):
                rows.append(missing)


def _report_data(service, request, rows, extra_run_ids=(), *, group=None, cancelled=lambda: False):
    """Gather only reports in the selected task scope, including local delivery manifests."""
    from vstacklens.application.desktop_deliveries import read_deliveries

    _include_missing_standard_reports(service, request, rows, group, cancelled)
    ids = {str(row.run_id) for row in rows if getattr(row, "run_id", None)}
    ids.update(str(value) for value in extra_run_ids if value)
    if group is not None:
        if any(row.run_id and not group.contains(row.run_id) for row in rows):
            raise ValueError("报告列表包含当前环境组以外的任务")
        ids.intersection_update(group.run_ids)
    formats = {run_id: service.desktop_report_formats(request.db_path, run_id) for run_id in ids}
    metadata = {}
    for row in rows:
        if cancelled():
            raise CancelledError()
        path = getattr(row, "payload_path", None)
        if path and path.is_file():
            try:
                reader = getattr(service, "_read_report_payload", None)
                payload = reader(path) if callable(reader) else json.loads(path.read_text(encoding="utf-8"))
                metadata[str(path)] = payload.get("metadata", {})
            except (OSError, ValueError, AttributeError):
                pass
    targets = {}
    if request.db_path.is_file() and ids:
        try:
            with closing(sqlite3.connect(request.db_path.as_uri() + "?mode=ro", uri=True)) as conn:
                targets = dict(conn.execute(
                    "SELECT r.run_id,v.host FROM inspection_runs r JOIN vcenters v ON v.vcenter_id=r.vcenter_id "
                    "WHERE r.run_id IN (SELECT value FROM json_each(?))",
                    (json.dumps(sorted(ids)),),
                ))
        except sqlite3.Error:
            pass
    extra, delivery_formats, records = read_deliveries(
        request.report_root, request.db_path, request.environment_id, cancelled, environment_group=group,
    )
    known = {str(row.payload_path) for row in rows}
    rows.extend(row for row in extra if str(row.payload_path) not in known)
    for record in records:
        key = record["record_path"]
        if key in delivery_formats or (record.get("kind") == "bestpractice" and not record.get("formats")):
            metadata[key] = {"desktop_formats": delivery_formats.get(key, {}), "desktop_record": record}
    return formats, metadata, targets


def _product_data(db: Path, cancelled):
    """Read product archives and run snapshots without accessing any widgets."""
    from vstacklens.products import store
    result = {'ready': False, 'targets': [], 'rows': [], 'runs': {}, 'target_runs': {}}
    try:
        ready = db.is_file() and store.schema_ready(db)
    except (sqlite3.Error, OSError):
        ready = False
    if not ready:
        return result
    result['ready'] = True
    result['targets'] = store.list_targets(db, include_vcenter=False)
    result['rows'] = store.list_runs(db)
    with sqlite3.connect(db.as_uri() + '?mode=ro', uri=True) as conn:
        for run_id, target_id in conn.execute('SELECT run_id, target_id FROM integrated_target_runs'):
            result['target_runs'].setdefault(target_id, set()).add(run_id)
    for row in result['rows']:
        if cancelled():
            raise CancelledError()
        try:
            result['runs'][row['run_id']] = store.load_run(db, row['run_id'])
        except (OSError, ValueError, TypeError, sqlite3.Error):
            result['runs'][row['run_id']] = None
    return result


class DesktopReportScanWorker(QThread):
    """Refresh report discovery without reconstructing the other pages."""
    completed = Signal(object, object)
    failed = Signal(str)
    source_changed = Signal(object)
    group_retired = Signal(object, object)

    def __init__(self, service: InspectionService, request: DesktopRefreshRequest, parent=None):
        super().__init__(parent)
        self.service = service
        self.request = request

    def request_cancel(self) -> None:
        self.requestInterruption()

    def _cancel_requested(self):
        from vstacklens.desktop.refresh_priority import wait_for_theme
        wait_for_theme(self.isInterruptionRequested)
        return self.isInterruptionRequested()

    def run(self) -> None:
        request = self.request
        try:
            _, group = _request_groups(request)
            scope = _reader_scope(self.service.list_report_packages, request, group)
            from vstacklens.reports.customer_caliber import yaml_rules
            yaml_rules()
            self.service._defer_disk_cache_writes = True
            self.service._desktop_summary_only = True
            self.service._pending_disk_cache_writes = {}
            self.service._report_payload_cache = {}
            begin_guard = getattr(self.service, 'begin_fingerprint_guard', None)
            if callable(begin_guard):
                begin_guard(request.db_path,batch=True)
            rows = self.service.list_report_packages(
                request.db_path, report_root=request.report_root,
                compat_db_path=request.compat_db_path,
                cancel_requested=self._cancel_requested, **scope)
            formats, metadata, targets = _report_data(
                self.service, request, rows, group=group, cancelled=self._cancel_requested,
            )
            validate_guard = getattr(self.service, 'validate_fingerprint_guard', None)
            if callable(validate_guard) and not validate_guard(publish=True):
                raise RefreshSourceChanged()
            if not self.isInterruptionRequested():
                self.completed.emit(request, (rows, formats, metadata, targets,
                                              _cache_writes(self.service)))
        except RetiredGroup as exc:
            if not self.isInterruptionRequested():
                self.group_retired.emit(request, exc.groups)
                self.failed.emit(str(exc))
        except RefreshSourceChanged:
            self.source_changed.emit(request)
        except CancelledError:
            return
        except Exception as exc:  # Keep the already displayed results on failure.
            LOGGER.exception('Desktop report directory scan failed: %s', type(exc).__name__)
            self.failed.emit('报告目录刷新失败，请稍后重试。')
        finally:
            end_guard = getattr(self.service, 'end_fingerprint_guard', None)
            if callable(end_guard):
                end_guard()
            self.service._pending_disk_cache_writes = {}
            self.service._defer_disk_cache_writes = False
            self.service._desktop_summary_only = False
            self.service._report_payload_cache = None


class DesktopRefreshWorker(QThread):
    """Read data off the GUI thread; never access widgets from this worker."""

    completed = Signal(object)
    preview_ready = Signal(object, object, object)
    failed = Signal(str)
    source_changed = Signal(object)
    group_retired = Signal(object, object)

    def __init__(
        self, service: InspectionService, request: DesktopRefreshRequest, parent=None, *,
        include_preview=True, base_result: DesktopRefreshResult | None = None,
    ) -> None:
        super().__init__(parent)
        self.service = service
        self.request = request
        self.include_preview = include_preview
        self.base_result = base_result

    def request_cancel(self) -> None:
        self.requestInterruption()

    def _check_cancelled(self) -> None:
        from vstacklens.desktop.refresh_priority import wait_for_theme
        wait_for_theme(self.isInterruptionRequested)
        if self.isInterruptionRequested():
            raise CancelledError()

    def _check_browse_source(self):
        self._check_cancelled()
        request = self.request
        if (
            database_signature(request.db_path) != request.db_signature
            or database_signature(request.compat_db_path) != request.compat_signature
        ):
            raise RefreshSourceChanged()

    def _read_browse_view(self, group, products):
        request = self.request
        run_id = request.browse_run_id
        if run_id is None:
            return None, False
        self._check_browse_source()
        if request.product_target_id or not request.db_path.is_file():
            return None, True
        if group is None and not request.environment_id:
            return None, True
        if group is not None and not group.contains(run_id):
            return None, True
        from vstacklens.application.historical_view import read_historical_view

        history = read_historical_view(
            self.service, request.db_path, run_id, environment_group=group,
            environment_id=group.representative_id if group else request.environment_id,
            products=products, cancelled=self.isInterruptionRequested,
        )
        self._check_browse_source()
        return history, history is None

    def _browse_only_result(self, groups, group):
        base = self.base_result
        request = self.request
        if base is None or base.request.browse_run_id == request.browse_run_id:
            return None
        if replace(base.request, browse_run_id=request.browse_run_id) != request:
            return None
        self._check_browse_source()
        if base.active_group != group or base.environment_groups != groups:
            return None
        proof = _browse_source_proof(self.service)
        if proof is None or proof != base._source_proof:
            return None
        history, rejected = self._read_browse_view(group, base.products)
        validate = getattr(self.service, "validate_fingerprint_guard", None)
        if callable(validate) and not validate():
            raise RefreshSourceChanged()
        self._check_browse_source()
        # Keep the existing latest projection and file formats. Only the risk
        # and asset presentation may consume historical_view.
        from vstacklens.desktop.risk_customer import customer_risk_views
        customer_view = customer_risk_views(base.home_view, base.asset_records, history, cached=base.customer_risk_view)
        return replace(
            base, request=request, historical_view=history, browse_rejected=rejected,
            customer_risk_view=customer_view,
            cache_writes=[], environment_groups=groups, active_group=group,
        )

    def run(self) -> None:
        request = self.request
        try:
            from vstacklens.reports.customer_caliber import yaml_rules
            yaml_rules()
            self.service._defer_disk_cache_writes = True
            self.service._desktop_summary_only = True
            self.service._pending_disk_cache_writes = {}
            self.service._report_payload_cache = {}
            self._check_cancelled()
            begin_guard = getattr(self.service, 'begin_fingerprint_guard', None)
            if callable(begin_guard):
                begin_guard(request.db_path,batch=True)
            if request.db_signature[0] == (-1, -1):
                raise OSError("Cannot inspect the local database")
            if request.db_path.is_file():
                with closing(sqlite3.connect(request.db_path.as_uri() + "?mode=ro", uri=True)) as conn:
                    conn.execute("PRAGMA query_only=ON")
                    conn.execute("PRAGMA schema_version").fetchone()
            # Custom service implementations used by embedded clients may not
            # implement the optional fast-preview arguments. Keep their normal
            # path intact and never guess unsupported keyword arguments.
            groups, group = _request_groups(request)
            browse_only = self._browse_only_result(groups, group)
            if browse_only is not None:
                self._check_cancelled()
                self.completed.emit(browse_only)
                return
            from vstacklens.desktop.presentation import task_numbers
            try:
                numbers = task_numbers(request.db_path)
            except (sqlite3.Error, OSError):
                numbers = {}
            close_choice, close_choice_error = 'ask', False
            if request.db_path.is_file():
                try:
                    with sqlite3.connect(request.db_path.as_uri() + '?mode=ro', uri=True) as conn:
                        exists = conn.execute(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schedule_preferences'"
                        ).fetchone()
                        row = None
                        if exists:
                            row = conn.execute(
                                "SELECT value FROM schedule_preferences WHERE name='close_choice'"
                            ).fetchone()
                    if row and row[0] in {'tray', 'exit'}:
                        close_choice = row[0]
                except (sqlite3.Error, OSError):
                    close_choice_error = True
            read_dashboard = self.service.get_latest_valid_desktop_data
            if self.include_preview and 'include_trend' in inspect.signature(read_dashboard).parameters:
                preview_scope = _reader_scope(read_dashboard, request, group)
                preview = read_dashboard(
                    request.db_path, include_trend=False, include_history_caliber=False,
                    cancel_requested=self.isInterruptionRequested, **preview_scope,
                )
                if group is not None and preview.run_id and not group.contains(preview.run_id):
                    raise ValueError("预览任务不属于所选环境组")
                self._check_cancelled()
                preview_ids = {row.run_id for row in preview.recent_reports if row.run_id}
                if preview.run_id:
                    preview_ids.add(preview.run_id)
                preview_formats = {run_id: self.service.desktop_report_formats(request.db_path, run_id)
                                   for run_id in preview_ids}
                validate_guard = getattr(self.service, 'validate_fingerprint_guard', None)
                if callable(validate_guard) and not validate_guard():
                    raise RefreshSourceChanged()
                self.preview_ready.emit(request, preview, (numbers, preview_formats))
            if group is not None:
                dashboard = read_dashboard(
                    request.db_path, cancel_requested=self.isInterruptionRequested,
                    **_reader_scope(read_dashboard, request, group),
                )
                scoped = dashboard
                if scoped.run_id and not group.contains(scoped.run_id):
                    raise ValueError("巡检结果不属于所选环境组")
            else:
                dashboard = read_dashboard(request.db_path, cancel_requested=self.isInterruptionRequested)
                self._check_cancelled()
                if request.environment_id:
                    scoped = read_dashboard(
                        request.db_path, environment_id=request.environment_id,
                        cancel_requested=self.isInterruptionRequested,
                    )
                else:
                    scoped = dashboard
            self._check_cancelled()
            history = self.service.list_report_history(
                request.db_path, cancel_requested=self.isInterruptionRequested,
                **_reader_scope(self.service.list_report_history, request, group),
            )
            self._check_cancelled()
            if group is not None and any(not group.contains(row.run_id) for row in history):
                raise ValueError("历史列表包含当前环境组以外的任务")
            reports = self.service.list_report_packages(
                request.db_path, report_root=request.report_root,
                compat_db_path=request.compat_db_path, cancel_requested=self.isInterruptionRequested,
                **_reader_scope(self.service.list_report_packages, request, group),
            )
            self._check_cancelled()
            run_id = scoped.run_id
            risks = (self.service.list_platform_findings(request.db_path, run_id, include_non_reported=True)
                     if run_id else [])
            self._check_cancelled()
            assets = self.service.list_platform_assets(request.db_path, run_id) if run_id else []
            evidence = self.service.list_certificate_license_evidence(request.db_path, run_id) if run_id else []
            from vstacklens.desktop.data3a2 import inventory
            asset_records = inventory(request.db_path, run_id)
            self._check_cancelled()
            comparison = self.service.get_history_comparison(
                request.db_path, request.baseline_run_id, request.comparison_run_id,
                cancel_requested=self.isInterruptionRequested,
                **_reader_scope(self.service.get_history_comparison, request, group),
            )
            self._check_cancelled()
            all_history_ids = [row.run_id for row in history + dashboard.recent_reports if row.run_id]
            report_formats, report_metadata, report_targets = _report_data(
                self.service, request, reports, all_history_ids + [dashboard.run_id, scoped.run_id,
                getattr(comparison, 'baseline_run_id', None), getattr(comparison, 'comparison_run_id', None)],
                group=group, cancelled=self.isInterruptionRequested,
            )
            self._check_cancelled()
            products = _product_data(request.db_path, self.isInterruptionRequested)
            archives = self.service.list_environment_archives(request.db_path)
            environment_has_runs = False
            if group is not None:
                environment_has_runs = bool(group.run_ids)
            elif request.environment_id:
                environment_has_runs = bool(
                    self.service.environment_run_ids(request.db_path, request.environment_id)
                )
            archive_histories = {}
            for archive in archives:
                self._check_cancelled()
                rows = self.service.list_report_history(request.db_path, environment_id=archive.environment_id,
                                                        include_caliber=False,
                                                        cancel_requested=self.isInterruptionRequested)
                archive_histories[archive.environment_id] = [
                    (row, tuple(self.service.desktop_report_formats(request.db_path, row.run_id))) for row in rows
                ]
            self._check_cancelled()
            if request.db_path.is_file():
                from vstacklens.application.caliber_cache import prune_disk_cache
                try:
                    with sqlite3.connect(request.db_path.as_uri() + '?mode=ro', uri=True) as conn:
                        live_run_ids = {str(row[0]) for row in conn.execute('SELECT run_id FROM inspection_runs')}
                    prune_disk_cache(request.db_path, live_run_ids)
                except sqlite3.Error:
                    pass  # No schema: never delete cache entries without a live-run list.
            from vstacklens.application.home_view import build_home_view
            if group is not None and not scoped.run_id:
                home_view = {
                    "has_data": False, "environment_id": group.representative_id,
                    "environment_name": group.display_name, "group_key": group.key,
                }
            else:
                home_view = build_home_view(
                    request.db_path, request.environment_id, service=self.service, run_id=scoped.run_id,
                    records=asset_records, evidence=evidence, caliber=scoped.customer_caliber,
                    product_data=products, environment_group=group,
                )
            metadata = {}
            if request.db_path.is_file():
                with sqlite3.connect(request.db_path.as_uri() + '?mode=ro', uri=True) as conn:
                    for archive in archives:
                        recent = []
                        version = None
                        for item, formats in archive_histories.get(archive.environment_id, [])[:3]:
                            summary = {}
                            if item.run_status == 'success':
                                summary = self.service.get_customer_caliber_summary(request.db_path, item.run_id)
                            recent.append({'run_id':item.run_id,'time':item.finished_at or item.updated_at,
                                'health':(summary.get('health') or {}).get('label') or item.run_status,
                                'count':summary.get('problem_count')})
                            if version is None and item.run_status == 'success':
                                row = conn.execute(
                                    "SELECT properties_json FROM inventory_objects "
                                    "WHERE run_id=? AND object_type='vCenter' LIMIT 1",
                                    (item.run_id,),
                                ).fetchone()
                                if row:
                                    props = json.loads(row[0])
                                    props = props.get('properties', props)
                                    version = props.get('version')
                        metadata[archive.environment_id] = {'version':version,'recent':recent}
            for target in products.get('targets', []):
                for run in products.get('runs', {}).values():
                    module=next((m for m in run.get('modules', []) if m.get('target_id')==target.target_id),None)
                    if module:
                        metadata[target.target_id] = {'version': module.get('version'), 'recent': []}
                        break
            home_view['archive_metadata']=metadata
            home_view['customers']=self.service.list_environment_customers(request.db_path)
            home_view['task_types']={}
            if request.db_path.is_file():
                with sqlite3.connect(request.db_path.as_uri()+'?mode=ro',uri=True) as conn:
                    tables={r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    if 'standard_batch_items' in tables:
                        scheduled = set()
                        if 'schedule_occurrences' in tables:
                            scheduled = {
                                row[0] for row in conn.execute(
                                    'SELECT batch_id FROM schedule_occurrences WHERE batch_id IS NOT NULL'
                                )
                            }
                        home_view['task_types'] = {
                            row[0]: ('计划巡检' if row[1] in scheduled else '批量巡检')
                            for row in conn.execute(
                                'SELECT run_id,batch_id FROM standard_batch_items WHERE run_id IS NOT NULL'
                            )
                        }
            home_view['task_outcomes'] = {}
            if request.db_path.is_file():
                from vstacklens.desktop.field_scope import batch_outcome
                with sqlite3.connect(request.db_path.as_uri() + '?mode=ro', uri=True) as conn:
                    if 'standard_batch_items' in {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
                        cursor = conn.execute('SELECT * FROM standard_batch_items WHERE run_id IS NOT NULL')
                        columns = [c[0] for c in cursor.description]
                        for values in cursor:
                            item = dict(zip(columns, values))
                            home_view['task_outcomes'][item['run_id']] = {'state': batch_outcome(item), 'reason': item.get('reason', '')}
            from vstacklens.application.deep_desktop import read_deep_base
            execute_id = group.representative_id if group is not None else request.environment_id
            deep_base = read_deep_base(request.db_path, execute_id)
            if group is not None and deep_base.get("eligible") and not group.contains(deep_base["standard_run_id"]):
                deep_base = {"eligible": False, "reason": "请先完成当前环境的标准巡检", "hosts": []}
            home_view["deep_base"] = deep_base
            from vstacklens.desktop.november_history import history_view_payload

            history_scope = {"environment_group": group} if group is not None else {}
            history_view = history_view_payload(self.service, request, comparison, home_view, **history_scope)
            from vstacklens.application.trend_view import trend_attention

            history_view["trend_attention"] = trend_attention(home_view)
            latest_cache_writes = _cache_writes(self.service)
            historical_view, browse_rejected = self._read_browse_view(group, products)
            from vstacklens.desktop.risk_customer import customer_risk_views
            customer_view = customer_risk_views(home_view, asset_records, historical_view)
            self._check_cancelled()
            validate_guard = getattr(self.service, "validate_fingerprint_guard", None)
            if callable(validate_guard) and not validate_guard(publish=True):
                raise RefreshSourceChanged()
            self._check_cancelled()
            from vstacklens.application.home_cache import publish_home_cache

            if request.product_target_id is None:
                publish_home_cache(
                    request.db_path, home_view, dashboard.run_id, execute_id,
                    environment_group=group, default_group=groups[0] if groups else None,
                )
            if request.browse_run_id is not None:
                self._check_browse_source()
            self.completed.emit(DesktopRefreshResult(
                request, dashboard, scoped, history, reports, risks, assets, evidence, comparison,
                archives, archive_histories, asset_records, report_formats, report_metadata,
                report_targets, products, numbers, environment_has_runs, latest_cache_writes,
                close_choice, close_choice_error, home_view, history_view, groups, group,
                historical_view=historical_view, browse_rejected=browse_rejected,
                customer_risk_view=customer_view,
                _source_proof=_browse_source_proof(self.service),
            ))
        except RetiredGroup as exc:
            if not self.isInterruptionRequested():
                self.group_retired.emit(request, exc.groups)
                self.failed.emit(str(exc))
        except RefreshSourceChanged:
            self.source_changed.emit(request)
        except CancelledError:
            return
        except Exception as exc:  # noqa: BLE001 - keep the window alive on read failures.
            LOGGER.exception("Desktop local data refresh failed: %s", type(exc).__name__)
            self.failed.emit("本地数据加载失败，请稍后重试。")
        finally:
            end_guard = getattr(self.service, 'end_fingerprint_guard', None)
            if callable(end_guard):
                end_guard()
            self.service._pending_disk_cache_writes = {}
            self.service._defer_disk_cache_writes = False
            self.service._desktop_summary_only = False
            self.service._report_payload_cache = None
