from __future__ import annotations
from vstacklens.desktop.field_scope import database_view

import hashlib
import json
import sys
from copy import copy
from datetime import datetime
from pathlib import Path
from typing import Any
from vstacklens.collection import tls_policy

from vstacklens.application import (
    AuthService,
    DashboardData,
    DEFAULT_CUSTOMER_NAME,
    DEFAULT_LOG_ANALYSIS_TITLE,
    DEFAULT_LOG_CHECK_TITLE,
    DEFAULT_REPORT_TITLE,
    DEFAULT_SITE_NAME,
    DesktopInspectionConfig,
    CheckEvidenceItem,
    HistoryAssetChangeItem,
    HistoryComparison,
    HistoryRiskChangeItem,
    InspectionProgress,
    InspectionRunResult,
    InspectionService,
    InspectionState,
    LogAnalysisConfig,
    LogAnalysisProgress,
    LogAnalysisResult,
    DEFAULT_UPGRADE_COMPAT_TITLE,
    UpgradeCompatConfig,
    UpgradeCompatProgress,
    UpgradeCompatResult,
    PlatformAssetItem,
    PlatformFindingItem,
    ModelConfigProfile,
    ReportCenterItem,
    ReportHistoryItem,
    log_analysis_display_stats,
)
from vstacklens.application.cloud_log_diagnosis import (
    DEFAULT_CLOUD_API_URL,
    DEFAULT_CLOUD_MODEL,
    DEFAULT_CLOUD_PROVIDER,
    CloudModelClient,
    CloudModelConfig,
    sanitize_cloud_error,
)
from vstacklens.application.logging_config import (
APP_VERSION,
    configure_runtime_logging,
    get_logger,
    runtime_log_path,
    runtime_mode,
)
from vstacklens.desktop.layout3a import Layout3aMixin
from vstacklens.desktop.layout3a2 import Layout3a2Mixin
from vstacklens.desktop.layout3a2b import Layout3a2bMixin, material_date
from vstacklens.desktop.environment_archive import EnvironmentArchiveMixin
from vstacklens.desktop.product_inspection import ProductInspectionMixin
from vstacklens.desktop.inspection_progress_view import progress_view
from vstacklens.desktop.batch_inspection import BatchInspectionMixin
from vstacklens.desktop.scheduled_inspection import ScheduledInspectionMixin
from vstacklens.desktop.tray_runtime import TrayRuntimeMixin
from vstacklens.desktop.presentation import local_time, ui_text
from vstacklens.reports.customer_names import hide_rule_ids
from vstacklens.desktop.modules import NAVIGATION_GROUPS, ModuleDescriptor, inspection_capabilities, primary_modules
from vstacklens.desktop.theme import COLORS, apply_application_theme, current_stylesheet, TYPOGRAPHY, SIZES
from vstacklens.desktop.topology import ProductLogo
from vstacklens.desktop.windowing import app_icon_path, enable_windows_dark_title_bar
from vstacklens.desktop.widgets import ElidingLabel, EmptyState, InfoCard, MetricCard, MetricValueLabel, NoWheelComboBox, PageHeader, PathLineEdit, RiskTrendChart, SectionCard, muted_label, risk_badge, status_badge
from vstacklens.db.repositories import actionable_risk_total


try:
    from PySide6.QtCore import QSize, Qt, QThread, QTimer, Signal
    from PySide6.QtGui import QAction, QColor, QFont, QFontDatabase, QIcon, QPainter, QPen, QPixmap
    from PySide6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QDialog,
        QFileDialog,
        QFormLayout,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QListWidget,
        QListWidgetItem,
        QMainWindow,
        QMessageBox,
        QProgressBar,
        QPushButton,
        QScrollArea,
        QSpinBox,
        QSplitter,
        QStackedWidget,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
    from vstacklens.desktop.data_refresh import (
        DesktopRefreshRequest, DesktopRefreshResult, DesktopRefreshWorker, DesktopReportScanWorker,
        DesktopCaliberCacheWorker, database_signature,
    )
except ImportError as exc:  # pragma: no cover - exercised only when launching the desktop UI.
    raise SystemExit("PySide6 未安装。请先安装 PySide6 后再启动桌面客户端。") from exc


LOGGER = get_logger(__name__)
PRODUCTION_IMPACT_TOOLTIP = (
    "本工具通过 vCenter SDK 读取清单、配置、告警和性能数据，不会创建、删除或修改虚拟机、主机、快照、权限、告警、网络或存储配置。"
    "巡检过程会对 vCenter 产生轻量查询压力，大型环境建议在非业务高峰期执行。"
    "单项采集异常会降级处理，不中断整体巡检。"
)
FRIENDLY_DB_LOCK_ERROR = "本地数据库暂时被占用，请稍后重试。如多次出现，请关闭并重新打开软件。"


def friendly_error_message(error: str) -> str:
    lower = (error or "").lower()
    if "database is locked" in lower or "database table is locked" in lower or "database schema is locked" in lower:
        return FRIENDLY_DB_LOCK_ERROR
    return hide_rule_ids(error)


def password_visibility_icon(*, visible: bool) -> QIcon:
    """Create the small offline eye icon used by the password field action."""
    pixmap = QPixmap(22, 22)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.Antialiasing)
    painter.setPen(QPen(QColor(COLORS["subtext"]), 1.8))
    painter.setBrush(Qt.NoBrush)
    painter.drawEllipse(3, 7, 16, 10)
    painter.setBrush(QColor(COLORS["subtext"]))
    painter.setPen(Qt.NoPen)
    painter.drawEllipse(9, 10, 4, 4)
    if visible:
        painter.setPen(QPen(QColor(COLORS["subtext"]), 1.8))
        painter.drawLine(4, 4, 18, 18)
    painter.end()
    return QIcon(pixmap)


def configure_chinese_font(app: QApplication) -> str | None:
    if hasattr(app, "_vstacklens_font_family"):
        font = QFont(app._vstacklens_font_family); font.setPixelSize(TYPOGRAPHY["body"]); app.setFont(font)
        return app._vstacklens_font_family
    font_candidates = [
        Path(r"C:\Windows\Fonts\msyh.ttc"),
        Path(r"C:\Windows\Fonts\simsun.ttc"),
        Path(r"C:\Windows\Fonts\simhei.ttf"),
        Path(r"C:\Windows\Fonts\Deng.ttf"),
    ]
    for font_path in font_candidates:
        if not font_path.exists():
            continue
        font_id = QFontDatabase.addApplicationFont(str(font_path))
        if font_id < 0:
            continue
        families = QFontDatabase.applicationFontFamilies(font_id)
        if families:
            family = "Microsoft YaHei UI" if "Microsoft YaHei UI" in families else families[0]
            bold_path = font_path.with_name("msyhbd.ttc")
            if font_path.name.lower() == "msyh.ttc" and bold_path.exists():
                bold_id = QFontDatabase.addApplicationFont(str(bold_path))
                if bold_id >= 0: print(f"Loaded Chinese bold font: {bold_path}")
            font = QFont(family); font.setPixelSize(TYPOGRAPHY["body"]); app.setFont(font)
            app._vstacklens_font_family = family
            print(f"Loaded Chinese UI font: {family} ({font_path})")
            return family
    print("Warning: no Chinese UI font could be loaded; using Qt default font.")
    return None


class LoginWindow(QDialog):
    def __init__(self, auth_service: AuthService | None = None, parent: QWidget | None = None) -> None:
        if not QApplication.instance().styleSheet():apply_application_theme(QApplication.instance(),"light")
        super().__init__(parent)
        self.auth_service = auth_service or AuthService()
        self.authenticated = False
        self.logged_in_username = ""
        self._startup_callback = None
        self.setWindowTitle("VStackLens · 虚拟化巡检工作台")
        self.setWindowIcon(QIcon(str(app_icon_path())))
        self.resize(480, 560)
        self.setMinimumSize(360, 500)
        self.setObjectName("loginWindow")
        enable_windows_dark_title_bar(self)

        root = QVBoxLayout(self)
        root.setContentsMargins(24, 24, 24, 20)
        root.setSpacing(0)
        root.addStretch(1)
        class LoginForm(QWidget):
            def sizeHint(self) -> QSize:
                hint = super().sizeHint()
                hint.setWidth(340)
                return hint

        form = LoginForm()
        form.setObjectName("loginForm")
        form.setMaximumWidth(340)
        form_layout = QVBoxLayout(form)
        form_layout.setContentsMargins(0, 0, 0, 0)
        form_layout.setSpacing(8)

        brand = QHBoxLayout()
        brand.setSpacing(10)
        brand.addStretch(1)
        logo = ProductLogo()
        logo.setFixedSize(78, 64)
        title = QLabel("VStackLens")
        title.setObjectName("loginTitle")
        brand.addWidget(logo)
        brand.addWidget(title)
        brand.addStretch(1)
        subtitle = QLabel("虚拟化巡检与报告工作台")
        subtitle.setObjectName("loginSubtitle")
        subtitle.setAlignment(Qt.AlignCenter)
        account_hint = QLabel("本地账号登录")
        account_hint.setObjectName("loginAccountHint")
        account_hint.setAlignment(Qt.AlignCenter)

        self.username_input = QLineEdit()
        self.username_input.setObjectName("loginInput")
        self.username_input.setPlaceholderText("输入用户名")
        self.username_input.setMinimumHeight(38)
        saved_username = self.auth_service.load_saved_username() or AuthService.DEFAULT_USERNAME
        if saved_username:
            self.username_input.setText(saved_username)
        self.password_input = QLineEdit()
        self.password_input.setObjectName("loginInput")
        self.password_input.setMinimumHeight(38)
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText("请输入本地密码")
        self.password_input.returnPressed.connect(self._login)
        self.password_visibility_action = QAction(password_visibility_icon(visible=False), "", self.password_input)
        self.password_input.addAction(self.password_visibility_action, QLineEdit.TrailingPosition)
        self.password_visibility_action.setToolTip("显示密码")
        self.password_visibility_action.triggered.connect(self._toggle_password_visibility)
        self.remember_username = QCheckBox("记住用户名")
        self.remember_username.setChecked(bool(saved_username))
        self.error_label = QLabel("")
        self.error_label.setObjectName("loginError")
        self.error_label.setWordWrap(True)
        self.error_label.setAlignment(Qt.AlignLeft | Qt.AlignTop)
        self.error_label.hide()
        # Keep the existing authentication hide/show behavior inside a stable slot.
        error_slot = QWidget()
        error_slot.setObjectName("loginErrorSlot")
        error_slot.setFixedHeight(max(44, self.error_label.fontMetrics().lineSpacing() * 2))
        error_layout = QVBoxLayout(error_slot)
        error_layout.setContentsMargins(0, 0, 0, 0)
        error_layout.setSpacing(0)
        error_layout.addWidget(self.error_label)

        self.login_button = QPushButton("登录")
        self.login_button.setObjectName("loginPrimaryButton")
        self.login_button.setMinimumHeight(38)
        self.login_button.setDefault(True)
        self.login_button.clicked.connect(self._login)

        username_label = QLabel("用户名")
        username_label.setObjectName("loginFieldLabel")
        password_label = QLabel("密码")
        password_label.setObjectName("loginFieldLabel")
        form_layout.addLayout(brand)
        form_layout.addWidget(subtitle)
        form_layout.addWidget(account_hint)
        username_field = QVBoxLayout()
        username_field.setSpacing(4)
        username_field.addWidget(username_label)
        username_field.addWidget(self.username_input)
        password_field = QVBoxLayout()
        password_field.setSpacing(4)
        password_field.addWidget(password_label)
        password_field.addWidget(self.password_input)
        form_layout.addLayout(username_field)
        form_layout.addLayout(password_field)
        form_layout.addWidget(self.remember_username)
        form_layout.addWidget(error_slot)
        form_layout.addWidget(self.login_button)
        centered_form = QHBoxLayout()
        centered_form.setContentsMargins(0, 0, 0, 0)
        centered_form.addStretch(1)
        centered_form.addWidget(form)
        centered_form.addStretch(1)
        root.addLayout(centered_form)
        root.addStretch(1)
        footer = muted_label(f"版本 {APP_VERSION}")
        footer.setObjectName("loginVersion")
        footer.setAlignment(Qt.AlignCenter)
        root.addWidget(footer)
        self.setTabOrder(self.username_input, self.password_input)
        self.setTabOrder(self.password_input, self.remember_username)
        self.setTabOrder(self.remember_username, self.login_button)
        self.username_input.returnPressed.connect(self.password_input.setFocus)

    def _toggle_password_visibility(self) -> None:
        visible = self.password_input.echoMode() == QLineEdit.Normal
        self.password_input.setEchoMode(QLineEdit.Password if visible else QLineEdit.Normal)
        self.password_visibility_action.setIcon(password_visibility_icon(visible=not visible))
        self.password_visibility_action.setToolTip("显示密码" if visible else "隐藏密码")

    def _refresh_theme_icons(self) -> None:
        self.password_visibility_action.setIcon(
            password_visibility_icon(visible=self.password_input.echoMode() == QLineEdit.Normal)
        )

    def _login(self) -> None:
        username = self.username_input.text()
        password = self.password_input.text()
        if not self.auth_service.validate_login(username, password):
            self.error_label.setText("登录失败：本地用户名或密码不正确。")
            self.error_label.show()
            self.password_input.clear()
            self.password_input.setFocus()
            return
        self.auth_service.save_saved_username(username if self.remember_username.isChecked() else "")
        self.logged_in_username = username.strip()
        self.authenticated = True
        if self._startup_callback is not None:
            self.password_input.clear()
            self.login_button.setText("正在进入…")
            for control in (self.login_button, self.username_input, self.password_input, self.remember_username):
                control.setEnabled(False)
            QTimer.singleShot(0, self._startup_callback)
            return
        self.accept()

    def set_startup_callback(self, callback) -> None:
        """Leave the login visible until the actual main window is shown."""
        self._startup_callback = callback

    def startup_failed(self) -> None:
        self.authenticated = False
        self.login_button.setText("登录")
        for control in (self.login_button, self.username_input, self.password_input, self.remember_username):
            control.setEnabled(True)
        self.error_label.setText("主窗口启动失败，请查看运行日志后重试。")
        self.error_label.show()


class DefaultPasswordWarningDialog(QDialog):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("建议修改默认密码")
        self.setWindowIcon(QIcon(str(app_icon_path())))
        if not QApplication.instance().styleSheet():apply_application_theme(QApplication.instance(),"light")
        self.resize(420, 220)
        enable_windows_dark_title_bar(self)
        self.modify_now = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 22)
        layout.setSpacing(14)
        title = QLabel("建议修改默认密码")
        title.setObjectName("sectionTitle")
        body = QLabel("当前本地管理员账号仍使用默认密码。为避免未授权访问，建议立即修改。")
        body.setWordWrap(True)
        layout.addWidget(title)
        layout.addWidget(body)
        layout.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        later = QPushButton("稍后处理")
        later.clicked.connect(self.reject)
        now = QPushButton("立即修改")
        now.setObjectName("primaryButton")
        now.clicked.connect(self._accept_modify)
        row.addWidget(later)
        row.addWidget(now)
        layout.addLayout(row)

    def _accept_modify(self) -> None:
        self.modify_now = True
        self.accept()


class InspectionWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, service: InspectionService, config: DesktopInspectionConfig) -> None:
        super().__init__()
        self.service = service
        self.config = config
        self._cancel_requested = False

    def request_cancel(self) -> None:
        self._cancel_requested = True

    def cancel_requested(self) -> bool:
        return self._cancel_requested

    def run(self) -> None:
        try:
            self.completed.emit(
                self.service.run_vcenter_inspection(
                    self.config,
                    progress_callback=self.progress.emit,
                    cancel_requested=self.cancel_requested,
                )
            )
        except Exception as exc:  # noqa: BLE001 - surface all service errors to desktop users.
            from vstacklens.collection.diagnostics import exception_details
            from vstacklens.application.connection_probe import redact_sensitive
            LOGGER.error("Desktop inspection worker failed diagnostic=%s",exception_details(exc,secrets=(self.config.password,)))
            self.failed.emit(redact_sensitive(exc,self.config.password))


class LogAnalysisWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)
    cancelled = Signal()

    def __init__(self, service, config):
        super().__init__()
        self.service, self.config = service, config

    def request_cancel(self):
        self.requestInterruption()

    def run(self):
        import inspect
        from copy import copy
        try:
            service = self.service
            options = dict(progress_callback=self.progress.emit)
            if 'cancel_requested' in inspect.signature(service.run_log_analysis).parameters:
                options['cancel_requested'] = self.isInterruptionRequested
            elif hasattr(service, 'log_analysis_service'):
                engine = service.log_analysis_service
                if 'cancel_requested' in inspect.signature(engine.run).parameters:
                    # Keep the existing facade, without changing the shared service.
                    service = copy(service)
                    service.log_analysis_service = copy(engine)
                    service.log_analysis_service.run = lambda config, progress_callback=None: engine.run(
                        config, progress_callback=progress_callback,
                        cancel_requested=self.isInterruptionRequested)
            self.completed.emit(service.run_log_analysis(self.config, **options))
        except Exception as exc:
            from vstacklens.application import log_analysis_service as module
            cancelled_type = getattr(module, 'LogAnalysisCancelled', None)
            if cancelled_type is not None and isinstance(exc, cancelled_type):
                self.cancelled.emit()
            else:
                LOGGER.exception("Desktop log analysis worker failed")
                self.failed.emit(str(exc))


class UpgradeCompatWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(self, service: InspectionService, config: UpgradeCompatConfig) -> None:
        super().__init__()
        self.service = service
        self.config = config
        self._cancel_requested = False

    def request_cancel(self) -> None:
        self._cancel_requested = True

    def run(self) -> None:
        try:
            self.completed.emit(self.service.run_upgrade_compat(self.config, progress_callback=self.progress.emit, cancel_requested=lambda: self._cancel_requested))
        except Exception as exc:  # noqa: BLE001 - show application errors in the result panel.
            LOGGER.exception("Desktop upgrade compatibility worker failed")
            self.failed.emit(str(exc))


class UpgradeHclImportWorker(QThread):
    progress = Signal(object)
    completed = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        service: InspectionService,
        *,
        db_path: Path,
        source: str,
        file_path: Path | None,
        online: bool,
        vcg_client_id: str,
        vcg_client_secret: str,
    ) -> None:
        super().__init__()
        self.service = service
        self.db_path = db_path
        self.source = source
        self.file_path = file_path
        self.online = online
        self.vcg_client_id = vcg_client_id
        self.vcg_client_secret = vcg_client_secret

    def run(self) -> None:
        try:
            result = self.service.import_upgrade_hcl_data(
                db_path=self.db_path,
                source=self.source,
                file_path=self.file_path,
                online=self.online,
                vcg_client_id=self.vcg_client_id or None,
                vcg_client_secret=self.vcg_client_secret or None,
                progress_callback=self.progress.emit,
            )
            self.completed.emit(result)
        except Exception as exc:  # noqa: BLE001 - report a recoverable local import error in the UI.
            LOGGER.exception("Desktop HCL import failed")
            self.failed.emit(str(exc))


class CloudConnectionTestWorker(QThread):
    completed = Signal(object)

    def __init__(self, config: CloudModelConfig) -> None:
        super().__init__()
        self.config = config

    def run(self) -> None:
        try:
            self.completed.emit(CloudModelClient(self.config).test_connection())
        except Exception as exc:  # noqa: BLE001 - keep UI resilient.
            LOGGER.exception("Desktop cloud connection test failed")
            self.completed.emit(type("CloudTestFailure", (), {"ok": False, "fallback_reason": sanitize_cloud_error(exc, self.config.api_key), "elapsed_ms": 0})())


class ConnectionTestWorker(QThread):
    """Connect and authenticate once, without creating a run or saving config."""
    completed = Signal(object)

    def __init__(self, host: str, port: int, username: str, password: str, parent=None):
        super().__init__(parent)
        self.host, self.port = host, port
        self._username, self._password = username, password

    def request_cancel(self) -> None:
        # An SDK call already in progress must finish or time out safely.
        self.requestInterruption()

    def run(self) -> None:
        from vstacklens.application.connection_probe import (classify_connection_failure,
            log_connection_failure, redact_diagnostic_credentials, socket_probe)
        from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
        password = self._password
        try:
            collector = PyVmomiCollector(self.host, self._username, password, self.port,
                                        ssl_verify=tls_policy.verify_peer_certificate())
            collector.precheck()
            result = {'ok': True, 'message': '连接和登录成功。'}
        except Exception as exc:  # noqa: BLE001 - show sanitized connection diagnosis.
            diagnostic = classify_connection_failure(exc, self.host, self.port, secrets=(password,))
            port = socket_probe(self.host, self.port)
            diagnostic['port_probe'] = {key: redact_diagnostic_credentials(value, password)
                                        for key, value in port.as_dict().items()}
            log_connection_failure(diagnostic)
            result = {'ok': False, 'diagnostic': diagnostic}
        finally:
            self._username = ''
            self._password = ''
            password = ''
        if not self.isInterruptionRequested():
            self.completed.emit(result)


class UpgradeDataStatusWorker(QThread):
    """Check the local compatibility database without blocking the GUI."""

    completed = Signal(object, object)
    failed = Signal(str)

    def __init__(self, service: InspectionService, primary: Path, compat: Path, parent=None):
        super().__init__(parent)
        self.service = service
        self.primary = primary
        self.compat = compat

    def run(self) -> None:
        try:
            state = self.service.upgrade_compat_data_status(self.compat, seed_database_path=self.primary)
            releases = self.service.supported_upgrade_releases(self.compat)
            self.completed.emit(state, releases)
        except Exception as exc:  # Local HCL errors must not take down the shell.
            self.failed.emit(str(exc))


from vstacklens.desktop.workbench import WorkbenchMixin

from vstacklens.desktop.november_lists import NovemberListMixin

from vstacklens.desktop.november_special import NovemberSpecialMixin

from vstacklens.desktop.november_inspection import NovemberInspectionMixin

from vstacklens.desktop.november_history import NovemberHistoryMixin

from vstacklens.desktop.november_deep import NovemberDeepMixin

# Only these controls belonged to the previous home. Direct consumers can still
# request one of them. Normal layout and refresh use the visible HomePage.
_LEGACY_HOME_CONTROLS = frozenset({
    "asset_captions", "asset_groups", "asset_values", "certificate_fold", "certificate_summary_card",
    "conclusion_card", "conclusion_strip", "dashboard_all_risks", "dashboard_assets",
    "dashboard_certificate_detail", "dashboard_certificate_list", "dashboard_certificate_summary",
    "dashboard_certificate_toggle", "dashboard_empty_task_status", "dashboard_health_badge",
    "dashboard_health_value", "dashboard_issues", "dashboard_issues_card", "dashboard_issues_empty",
    "dashboard_metric_row", "dashboard_non_reported", "dashboard_problem_total", "dashboard_recent_card",
    "dashboard_reports_empty", "dashboard_reports_table", "dashboard_scope_label", "dashboard_stack",
    "dashboard_standard_report", "dashboard_summary_divider", "dashboard_task_hint", "dashboard_task_row",
    "dashboard_task_state", "risk_metric_labels", "standard_task_icon", "trend_card", "trend_chart",
    "trend_fold", "trend_text",
})


class MainWindow(NovemberDeepMixin, NovemberHistoryMixin, NovemberInspectionMixin, NovemberSpecialMixin, NovemberListMixin, WorkbenchMixin, ProductInspectionMixin, TrayRuntimeMixin, ScheduledInspectionMixin, BatchInspectionMixin, EnvironmentArchiveMixin, Layout3a2bMixin, Layout3a2Mixin, Layout3aMixin, QMainWindow):
    def __getattr__(self, name):
        # Some integrations and older tests access page controls directly.
        # Resolve those accesses through the same page-construction entry point.
        state = object.__getattribute__(self, '__dict__')
        if not state.get('_building_initial_pages', True):
            if name in _LEGACY_HOME_CONTROLS and not state.get("_building_legacy_home", False):
                self._ensure_legacy_dashboard()
                return super().__getattribute__(name)
            module = ('log_analysis' if name.startswith('log_') or name.startswith('open_log_') else
                      'upgrade_compat' if name.startswith('upgrade_') else
                      'license' if name.startswith('about_') else None)
            if module and module in state.get('_lazy_page_factories', {}):
                self._ensure_page(module)
                return super().__getattribute__(name)
        raise AttributeError(name)

    def __init__(
        self,
        service: InspectionService | None = None,
        auth_service: AuthService | None = None,
        current_username: str | None = None,
    ) -> None:
        super().__init__()
        self._building_initial_pages = True
        self._resize_layout_timer = QTimer(self)
        self._resize_layout_timer.setSingleShot(True)
        self._resize_layout_timer.timeout.connect(self._apply_resize_layout)
        self.service = service or InspectionService()
        self.auth_service = auth_service or AuthService()
        self.current_username = current_username or AuthService.DEFAULT_USERNAME
        self.worker: InspectionWorker | None = None
        self._connection_test_worker: ConnectionTestWorker | None = None
        self._connection_test_received = False
        self._last_connection_diagnostic = ''
        self.log_worker: LogAnalysisWorker | None = None
        self.upgrade_worker: UpgradeCompatWorker | None = None
        self.upgrade_hcl_import_worker: UpgradeHclImportWorker | None = None
        self._upgrade_status_worker: UpgradeDataStatusWorker | None = None
        self._upgrade_status_pending = False
        self._upgrade_status_started = False
        self._upgrade_status_scope = None
        self.cloud_test_worker: CloudConnectionTestWorker | None = None
        self._cloud_connection_test_ok = False
        self._cloud_connection_test_fingerprint = ""
        self._model_profile_form_loading = False
        self._model_profiles: list[ModelConfigProfile] = []
        self._running = False
        self.current_result: InspectionRunResult | None = None
        self.current_log_result: LogAnalysisResult | None = None
        self.current_upgrade_result: UpgradeCompatResult | None = None
        self.module_descriptors = primary_modules()
        self.module_index = {item.module_id: index for index, item in enumerate(self.module_descriptors)}
        self._risk_items: list[PlatformFindingItem] = []
        self._asset_items: list[PlatformAssetItem] = []
        self._check_evidence_items: list[CheckEvidenceItem] = []
        self._history_comparison: HistoryComparison | None = None
        self._history_combo_updating = False
        self._report_items: list[ReportCenterItem] = []
        self._environment_id = None
        self._inspection_environment_id = None
        self._environment_archives = []
        self._archive_history_cache = {}
        self._asset_records = []
        self._desktop_report_formats = {}
        self._report_metadata = {}
        self._report_targets = {}
        self._environment_has_runs = False
        self._product_data = {'loading': True, 'ready': False, 'targets': [], 'rows': [], 'runs': {}, 'target_runs': {}}
        self._overview = None
        self._scope_overview = None
        self._caliber_run_id = None
        self._task_numbers = {}
        self._all_risk_items: list[PlatformFindingItem] = []
        # One isolated service/cache is used by one refresh worker at a time.
        # The foreground inspection service is not shared with that worker.
        self._data_refresh_service = copy(self.service)
        self._data_refresh_service._customer_caliber_cache = {}
        self._data_refresh_service._customer_caliber_summary_cache = {}
        self._data_refresh_service._customer_caliber_sources = {}
        self._data_refresh_worker: DesktopRefreshWorker | None = None
        self._report_scan_worker: DesktopReportScanWorker | None = None
        self._caliber_write_worker: DesktopCaliberCacheWorker | None = None
        self._caliber_write_pending: dict[tuple, tuple] = {}
        self._report_scan_pending: DesktopRefreshRequest | None = None
        self._data_refresh_pending: DesktopRefreshRequest | None = None
        self._data_refresh_last: DesktopRefreshRequest | None = None
        self._data_refresh_scope = None
        self._data_refresh_scheduled = False
        self._archive_refresh_pending = True
        self._refresh_history_selection = None
        self._refresh_history_scope = None
        self.batch_worker = None
        self._batch_closing = False

        self.setWindowTitle("VStackLens · 虚拟化巡检工作台")
        self.setWindowIcon(QIcon(str(app_icon_path())))
        self.resize(1707, 960)
        self.setMinimumSize(800, 500)
        apply_application_theme(QApplication.instance(), self.service.load_config().ui_theme)
        enable_windows_dark_title_bar(self)

        self.nav = QListWidget()
        from vstacklens.desktop.navigation_icons import NavigationDelegate
        self.nav.setItemDelegate(NavigationDelegate(self.nav))
        self.nav.viewport().installEventFilter(self)
        self.nav.setIconSize(QSize(SIZES["navigation_icon"], SIZES["navigation_icon"]))
        self.nav.setObjectName("moduleNav")
        self.nav.setProperty("navigation", True)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.nav_rows = {}
        for title in NAVIGATION_GROUPS:
            heading = QListWidgetItem(ui_text(title))
            heading.setFlags(Qt.NoItemFlags)
            heading.setSizeHint(QSize(180, SIZES["navigation_group"]))
            group_font = QFont(self.font())
            group_font.setPixelSize(TYPOGRAPHY["navigation_group"])
            heading.setFont(group_font)
            self.nav.addItem(heading)
            for module in self.module_descriptors:
                if module.navigation_group == title:
                    self._add_navigation_item(module)
        self.nav_spacer = QListWidgetItem()
        self.nav_spacer.setFlags(Qt.NoItemFlags)
        self.nav.addItem(self.nav_spacer)
        for module in self.module_descriptors:
            if not module.navigation_group:
                self._add_navigation_item(module)
        self.nav.currentRowChanged.connect(self._switch_page)
        self.nav.currentRowChanged.connect(self._refresh_theme_icons)
        self._refresh_theme_icons()

        self.pages = QStackedWidget()
        factories = {
            "dashboard": self._dashboard_page, "vcenter_management": self._vcenter_management_page,
            "inspection_center": self._inspection_center_page, "risk_center": self._risk_center_page,
            "asset_center": self._asset_center_page, "history_compare": self._history_compare_page,
            "report_center": self._report_center_page, "log_analysis": self._log_analysis_page,
            "upgrade_compat": self._upgrade_compat_page, "settings": self._settings_page, "license": self._license_page,
            "vmware_operations": self._vmware_operations_page,
        }
        self._lazy_page_factories = {name: factories[name] for name in ('log_analysis', 'upgrade_compat', 'license', 'vmware_operations')}
        for module in self.module_descriptors:
            page = QWidget() if module.module_id in self._lazy_page_factories else factories[module.module_id]()
            self.pages.addWidget(page)
        self._dashboard_loading_label = self.home_page.loading
        self._arrange_page_actions()

        root = QWidget()
        root_layout = QVBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)
        body = QHBoxLayout()
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(0)
        body.addWidget(self._sidebar())
        workspace = QWidget()
        workspace_layout = QVBoxLayout(workspace)
        workspace_layout.setContentsMargins(0, 0, 0, 0)
        workspace_layout.setSpacing(0)
        self.context_bar = QFrame(workspace)
        self.context_bar.setObjectName("contextBar")
        self.context_bar.setFixedHeight(SIZES["context_height"])
        context_layout = QHBoxLayout(self.context_bar)
        context_layout.setContentsMargins(SIZES["page_margin"], 0, SIZES["page_margin"], 0)
        self.current_object_label = ElidingLabel("尚无巡检记录")
        self.current_object_label.setObjectName("contextObject")
        self.current_object_label.setWordWrap(False)
        context_layout.addWidget(self.current_object_label, 1)
        self.clear_environment_button = QPushButton("取消环境限定")
        self.clear_environment_button.clicked.connect(self._clear_environment_scope)
        self.clear_environment_button.hide()
        context_layout.addWidget(self.clear_environment_button)
        self.context_bar.hide()
        workspace_layout.addWidget(self.pages, 1)
        body.addWidget(workspace, 1)
        root_layout.addLayout(body, 1)
        self.setCentralWidget(root)

        self._init_workbench()
        self._load_saved_config()
        self._building_initial_pages = False
        self.go_to_module("dashboard")
        self._start_plan_runtime()
        self._initialize_tray()
        self._close_choice_edited = False
        self._nov_enable_autosave()
        self.close_choice_combo.activated.connect(lambda *_: setattr(self, '_close_choice_edited', True))
        QApplication.instance().aboutToQuit.connect(self._shutdown_data_refresh)

    def _add_navigation_item(self, module):
        item = QListWidgetItem(ui_text(module.module_name))
        item.setData(Qt.UserRole, module.module_id)
        item.setSizeHint(QSize(180, SIZES["navigation_row"]))
        self.nav_rows[module.module_id] = self.nav.count()
        self.nav.addItem(item)

    def _vmware_operations_page(self):
        from vstacklens.application.report_names import archive_address
        from vstacklens.desktop.november_reads import start_read
        from vstacklens.desktop.ops_ui import VMwareOperationsPage

        def current_address():
            if self._product_scope_target_id:
                return ""
            archive = next((item for item in self._environment_archives
                            if item.environment_id == self._environment_id), None)
            return archive_address(archive.address, archive.port) if archive is not None else ""

        self.operations_page = VMwareOperationsPage(
            lambda: self._environment_archives, current_address=current_address,
            read_async=lambda read, done, fail: start_read(self, read, done, fail),
        )
        self.operations_page.activity_changed.connect(self._show_operations_activity)
        return self.operations_page

    def _show_operations_activity(self):
        from vstacklens.desktop.navigation_icons import RUNNING_ROLE

        titles = self.operations_page.running_titles()
        item = self.nav.item(self.nav_rows["vmware_operations"])
        status = "执行中 · " + "、".join(titles) if titles else ""
        item.setData(RUNNING_ROLE, bool(titles))
        item.setData(Qt.AccessibleDescriptionRole, status)
        item.setToolTip(status)

    def _ensure_page(self, module_id: str) -> None:
        factory = self._lazy_page_factories.pop(module_id, None)
        if factory is None:
            return
        index = self.module_index[module_id]
        placeholder = self.pages.widget(index)
        try:
            page = factory()
            self._arrange_page_actions(page)
            cfg = self.service.load_config()
            if module_id == 'log_analysis':
                self.log_customer_input.clear()
                self.log_report_title_input.setText(DEFAULT_LOG_ANALYSIS_TITLE)
                self.log_report_dir_input.set_path_value(str(cfg.report_output_dir))
                self.log_cloud_enabled_input.setChecked(False)
                self._reload_log_analysis_profiles()
                self._batch2_log_privacy()
            elif module_id == 'upgrade_compat':
                self.upgrade_customer_input.clear()
                self.upgrade_report_title_input.setText(DEFAULT_UPGRADE_COMPAT_TITLE)
                self.upgrade_report_dir_input.set_path_value(str(cfg.report_output_dir))
                self.upgrade_hcl_status_label.setText('正在检查本地兼容性数据')
                self.upgrade_start_button.setEnabled(False)
            self.pages.insertWidget(index, page)
            self.pages.removeWidget(placeholder)
            placeholder.deleteLater()
        except Exception:
            # A failed build must remain retryable and must not masquerade as
            # an initialized page.
            if self.pages.indexOf(placeholder) >= 0:
                self._lazy_page_factories[module_id] = factory
            raise

    def _sidebar(self) -> QFrame:
        frame = QFrame()
        frame.setObjectName("sidebar")
        self.sidebar = frame
        frame.setFixedWidth(SIZES["sidebar"])
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(12, 14, 12, 8)
        layout.setSpacing(8)
        self._build_sidebar_header(layout)
        layout.addWidget(self.nav, 1)
        self._build_sidebar_footer(layout)
        return frame

    def _scroll_page(self, content: QWidget, *, horizontal: bool = False) -> QScrollArea:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded if horizontal else Qt.ScrollBarAlwaysOff)
        if horizontal:
            content.setMinimumWidth(content.minimumSizeHint().width())
        scroll.setWidget(content)
        return scroll

    def _dashboard_page(self) -> QWidget:
        from vstacklens.desktop.home_page import HomePage

        self.home_page = HomePage(self)
        self._legacy_dashboard_page = None
        self._legacy_home_preview = False
        return self.home_page

    def _ensure_legacy_dashboard(self):
        if self._legacy_dashboard_page is not None:
            return self._legacy_dashboard_page
        self._building_legacy_home = True
        try:
            page = Layout3aMixin._dashboard_page(self)
            page.setParent(self.home_page)
            page.hide()
            self._legacy_dashboard_page = page
            loading = QWidget()
            layout = QVBoxLayout(loading)
            self._legacy_home_loading_label = muted_label(self.home_page.loading.text())
            layout.addWidget(self._legacy_home_loading_label)
            layout.addStretch()
            self.dashboard_stack.addWidget(loading)
            if self._overview is None:
                self.dashboard_stack.setCurrentWidget(loading)
            else:
                Layout3aMixin._populate_dashboard(self, self._overview)
                if self._legacy_home_preview:
                    self._mark_legacy_trend_pending()
            self._populate_check_evidence()
        finally:
            self._building_legacy_home = False
        return self._legacy_dashboard_page

    def _mark_legacy_trend_pending(self):
        self.trend_fold.show()
        self.trend_fold.toggle.show()
        self.trend_fold.toggle.setText("▸ 风险趋势 · 正在计算…")
        self.trend_chart.hide()
        self.trend_text.setText("正在计算风险趋势…")

    def _vcenter_management_page(self) -> QWidget:
        return self._new_environment_page(self._environment_archive_page())

    def _inspection_center_page(self) -> QWidget:
        return self._new_inspection_page(Layout3aMixin._inspection_center_page(self))

    def _inspection_tree_panel(self) -> QWidget:
        card = SectionCard("客户 / vCenter")
        self.scope_label = QLabel("暂无已记录 vCenter")
        self.scope_label.setWordWrap(True)
        self.scope_hint = EmptyState("暂无评估数据", "完成首次健康评估后，将展示健康状态、风险、资产和报告。")
        card.layout.addWidget(self.scope_label)
        card.layout.addWidget(self.scope_hint)
        card.layout.addStretch(1)
        return card

    def _inspection_config_panel(self) -> QWidget:
        return Layout3aMixin._inspection_config_panel(self)

    def _inspection_log_panel(self) -> QWidget:
        return Layout3aMixin._inspection_log_panel(self)

    def _log_analysis_page(self) -> QWidget:
        return self._new_log_page(self._batch2_log_page())

    def _legacy_log_analysis_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader("日志分析", "导入 VMware support bundle 日志包并填写问题描述，生成独立 HTML / Word 日志分析报告。"))
        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self._log_analysis_config_panel())
        splitter.addWidget(self._log_analysis_result_panel())
        splitter.setSizes([650, 430])
        layout.addWidget(splitter, 1)
        return page

    def _log_analysis_config_panel(self) -> QWidget:
        card = SectionCard("日志分析输入")
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        form.setVerticalSpacing(8)
        form.setHorizontalSpacing(12)

        self.log_bundle_input = PathLineEdit()
        browse_bundle = QPushButton("选择日志包")
        browse_bundle.clicked.connect(self._choose_log_bundle)
        bundle_row = QWidget()
        bundle_layout = QHBoxLayout(bundle_row)
        bundle_layout.setContentsMargins(0, 0, 0, 0)
        bundle_layout.addWidget(self.log_bundle_input, 1)
        bundle_layout.addWidget(browse_bundle)

        self.log_problem_input = QTextEdit()
        self.log_problem_input.setMinimumHeight(140)
        self.log_problem_input.setPlaceholderText("请描述故障现象、发生时间、影响对象或已观察到的报错。")
        self.log_customer_input = QLineEdit()
        self.log_customer_input.setPlaceholderText(DEFAULT_CUSTOMER_NAME)
        self.log_report_title_input = QLineEdit()
        self.log_report_title_input.setPlaceholderText(DEFAULT_LOG_ANALYSIS_TITLE)
        self.log_report_dir_input = PathLineEdit()
        browse_output = QPushButton("选择目录")
        browse_output.clicked.connect(self._choose_log_report_dir)
        output_row = QWidget()
        output_layout = QHBoxLayout(output_row)
        output_layout.setContentsMargins(0, 0, 0, 0)
        output_layout.addWidget(self.log_report_dir_input, 1)
        output_layout.addWidget(browse_output)

        form.addRow("日志包路径", bundle_row)
        form.addRow("问题描述", self.log_problem_input)
        form.addRow("客户名称", self.log_customer_input)
        form.addRow("报告名称", self.log_report_title_input)
        form.addRow("报告输出目录", output_row)
        card.layout.addLayout(form)

        cloud_form = QFormLayout()
        cloud_form.setLabelAlignment(Qt.AlignRight)
        cloud_form.setVerticalSpacing(8)
        cloud_form.setHorizontalSpacing(12)
        self.log_cloud_enabled_input = QCheckBox("启用大模型辅助分析")
        self.log_cloud_enabled_input.setChecked(False)
        self.log_cloud_enabled_input.toggled.connect(self._log_cloud_selection_changed)
        self.log_model_profile_combo = NoWheelComboBox()
        self.log_model_profile_combo.currentIndexChanged.connect(self._log_cloud_selection_changed)
        self.log_model_input = NoWheelComboBox()
        self.log_model_input.currentIndexChanged.connect(self._log_cloud_selection_changed)
        self.log_refresh_models_button = QPushButton("刷新")
        self.log_refresh_models_button.clicked.connect(self._refresh_log_profile_models)
        self.log_cloud_status_label = muted_label("未测试")
        model_row = QWidget()
        model_layout = QHBoxLayout(model_row)
        model_layout.setContentsMargins(0, 0, 0, 0)
        model_layout.addWidget(self.log_model_input, 1)
        model_layout.addWidget(self.log_refresh_models_button)
        cloud_form.addRow("", self.log_cloud_enabled_input)
        cloud_form.addRow("模型配置", self.log_model_profile_combo)
        cloud_form.addRow("模型", model_row)
        cloud_form.addRow("状态", self.log_cloud_status_label)
        card.layout.addWidget(QLabel("大模型辅助分析"))
        card.layout.addLayout(cloud_form)

        row = QHBoxLayout()
        self.log_start_button = QPushButton("开始日志分析")
        self.log_start_button.setObjectName("primaryButton")
        self.log_start_button.clicked.connect(self._start_log_analysis)
        row.addWidget(self.log_start_button)
        row.addStretch(1)
        card.layout.addLayout(row)
        card.layout.addWidget(muted_label("日志分析是独立功能，仅基于导入的 support bundle 生成报告，不写入健康巡检结果。"))
        card.layout.addStretch(1)
        return card

    def _log_analysis_result_panel(self) -> QWidget:
        card = SectionCard("日志分析结果")
        self.log_stage_label = QLabel("等待日志分析")
        self.log_stage_label.setObjectName("sectionTitle")
        self.log_progress_bar = QProgressBar()
        self.log_progress_bar.setRange(0, 100)
        self.log_status_label = muted_label("导入日志包并填写问题描述后即可启动。")
        self.log_result_summary = QTextEdit()
        self.log_result_summary.setReadOnly(True)
        self.log_result_summary.setMinimumHeight(260)
        self.log_result_summary.setPlaceholderText("等待开始日志分析")
        self.open_log_html_button = QPushButton("打开 HTML 日志报告")
        self.open_log_html_button.setEnabled(False)
        self.open_log_html_button.clicked.connect(self._open_current_log_html_report)
        self.open_log_word_button = QPushButton("打开 Word 日志报告")
        self.open_log_word_button.setEnabled(False)
        self.open_log_word_button.clicked.connect(self._open_current_log_word_report)
        self.open_log_dir_button = QPushButton("打开报告目录")
        self.open_log_dir_button.setEnabled(False)
        self.open_log_dir_button.clicked.connect(self._open_current_log_report_dir)
        row = QHBoxLayout()
        row.addWidget(self.open_log_html_button)
        row.addWidget(self.open_log_word_button)
        row.addWidget(self.open_log_dir_button)
        card.layout.addWidget(self.log_stage_label)
        card.layout.addWidget(self.log_progress_bar)
        card.layout.addWidget(self.log_status_label)
        card.layout.addWidget(self.log_result_summary, 1)
        card.layout.addLayout(row)
        return card

    def _upgrade_compat_page(self) -> QWidget:
        return self._new_upgrade_page(self._batch2_upgrade_page())

    def _legacy_upgrade_compat_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader("升级兼容性", "按目标 ESXi 版本检查整机、基础设备和 vSAN 专项兼容性，结果独立于健康巡检。"))
        status_row = QWidget()
        status_layout = QHBoxLayout(status_row)
        status_layout.setContentsMargins(0, 0, 0, 0)
        self.upgrade_vcg_badge = status_badge("unknown", "VCG 未导入")
        self.upgrade_vsan_badge = status_badge("unknown", "vSAN HCL 未导入")
        status_layout.addWidget(self.upgrade_vcg_badge)
        status_layout.addWidget(self.upgrade_vsan_badge)
        status_layout.addStretch(1)
        self.upgrade_hcl_status_label = muted_label("正在读取 VCG / vSAN HCL 数据状态。")
        layout.addWidget(status_row)
        layout.addWidget(self.upgrade_hcl_status_label)
        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(self._upgrade_compat_config_panel())
        splitter.addWidget(self._upgrade_compat_result_panel())
        splitter.setChildrenCollapsible(False)
        splitter.setHandleWidth(8)
        splitter.setStretchFactor(0, 0)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([500, 760])
        layout.addWidget(splitter, 1)
        return page

    def _upgrade_compat_config_panel(self) -> QWidget:
        card = SectionCard("升级兼容性输入")
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        form.setVerticalSpacing(8)
        form.setHorizontalSpacing(12)
        self.upgrade_collection_combo = NoWheelComboBox()
        self.upgrade_collection_combo.addItem("连接 vCenter（推荐）", "vcenter")
        self.upgrade_collection_combo.addItem("导入 support bundle", "support_bundle")
        self.upgrade_collection_combo.currentIndexChanged.connect(self._upgrade_collection_changed)
        self.upgrade_release_combo = NoWheelComboBox()
        self.upgrade_release_combo.setEditable(True)
        self.upgrade_release_combo.lineEdit().setPlaceholderText("选择或输入目标版本（如 ESXi 8.0 U3）")
        self.upgrade_release_combo.setMinimumHeight(34)
        self.upgrade_release_combo.setMinimumWidth(260)
        self.upgrade_release_combo.setMinimumContentsLength(18)
        self.upgrade_release_combo.setToolTip("目标版本来自已导入的 HCL 数据。")
        self.upgrade_vsan_combo = NoWheelComboBox()
        self.upgrade_vsan_combo.addItem("自动（跟随集群配置）", "auto")
        self.upgrade_vsan_combo.addItem("强制包含", "force")
        self.upgrade_vsan_combo.addItem("强制跳过", "skip")
        self.upgrade_vsan_combo.setToolTip("自动适用于已有 vSAN 集群；强制包含用于评估未来组建 vSAN；强制跳过只检查基础升级兼容性。")
        self.upgrade_vcenter_input = QLineEdit()
        self.upgrade_vcenter_input.textChanged.connect(lambda: self._sync_upgrade_customer())
        self.upgrade_vcenter_input.setPlaceholderText("vCenter 地址或主机名")
        self.upgrade_username_input = QLineEdit()
        self.upgrade_username_input.setPlaceholderText("只读账号即可")
        self.upgrade_password_input = QLineEdit()
        self.upgrade_password_input.setEchoMode(QLineEdit.Password)
        self.upgrade_password_input.setPlaceholderText("不会写入报告")
        self.upgrade_bundle_input = PathLineEdit()
        choose_bundle = QPushButton("选择文件")
        choose_bundle.clicked.connect(self._choose_upgrade_bundle)
        bundle_row = QWidget()
        bundle_layout = QHBoxLayout(bundle_row)
        bundle_layout.setContentsMargins(0, 0, 0, 0)
        bundle_layout.addWidget(self.upgrade_bundle_input, 1)
        bundle_layout.addWidget(choose_bundle)
        self.upgrade_customer_input = QLineEdit()
        self.upgrade_report_title_input = QLineEdit()
        self.upgrade_report_dir_input = PathLineEdit()
        choose_dir = QPushButton("选择目录")
        choose_dir.clicked.connect(self._choose_upgrade_report_dir)
        report_row = QWidget()
        report_layout = QHBoxLayout(report_row)
        report_layout.setContentsMargins(0, 0, 0, 0)
        report_layout.addWidget(self.upgrade_report_dir_input, 1)
        report_layout.addWidget(choose_dir)
        self.upgrade_hcl_source_combo = NoWheelComboBox()
        self.upgrade_hcl_source_combo.addItem("VCG + vSAN HCL", "both")
        self.upgrade_hcl_source_combo.addItem("仅 VCG", "vcg")
        self.upgrade_hcl_source_combo.addItem("仅 vSAN HCL", "vsan")
        self.upgrade_hcl_source_combo.currentIndexChanged.connect(self._upgrade_hcl_import_options_changed)
        self.upgrade_hcl_mode_combo = NoWheelComboBox()
        self.upgrade_hcl_mode_combo.addItem("本地文件导入 / 更新", "local")
        self.upgrade_hcl_mode_combo.currentIndexChanged.connect(self._upgrade_hcl_import_options_changed)
        self.upgrade_hcl_path_input = PathLineEdit()
        self.upgrade_hcl_choose_button = QPushButton("选择文件")
        self.upgrade_hcl_choose_button.clicked.connect(self._choose_upgrade_hcl_source)
        hcl_path_row = QWidget()
        hcl_path_layout = QHBoxLayout(hcl_path_row)
        hcl_path_layout.setContentsMargins(0, 0, 0, 0)
        hcl_path_layout.addWidget(self.upgrade_hcl_path_input, 1)
        hcl_path_layout.addWidget(self.upgrade_hcl_choose_button)
        self.upgrade_hcl_vcg_id_input = QLineEdit()
        self.upgrade_hcl_vcg_id_input.setPlaceholderText("在线下载已关闭")
        self.upgrade_hcl_vcg_secret_input = QLineEdit()
        self.upgrade_hcl_vcg_secret_input.setEchoMode(QLineEdit.Password)
        self.upgrade_hcl_vcg_secret_input.setPlaceholderText("在线下载已关闭")
        self.upgrade_hcl_import_button = QPushButton("导入 / 更新 HCL 数据")
        self.upgrade_hcl_import_button.clicked.connect(self._start_upgrade_hcl_import)
        self.upgrade_hcl_import_status = muted_label("")
        self.upgrade_hcl_import_status.setWordWrap(True)
        self.upgrade_hcl_import_status.hide()
        for field in (
            self.upgrade_collection_combo, self.upgrade_release_combo, self.upgrade_vsan_combo,
            self.upgrade_vcenter_input, self.upgrade_username_input, self.upgrade_password_input,
            self.upgrade_bundle_input, self.upgrade_customer_input, self.upgrade_report_title_input,
            self.upgrade_report_dir_input, self.upgrade_hcl_source_combo, self.upgrade_hcl_mode_combo,
        ):
            field.setMinimumHeight(34)
        form.addRow("采集方式", self.upgrade_collection_combo)
        form.addRow(QLabel("HCL 数据（已内置）"))
        form.addRow("HCL 数据源", self.upgrade_hcl_source_combo)
        form.addRow("导入方式", self.upgrade_hcl_mode_combo)
        form.addRow("本地 HCL 文件", hcl_path_row)
        form.addRow("HCL 数据操作", self.upgrade_hcl_import_button)
        form.addRow("", self.upgrade_hcl_import_status)
        form.addRow(QLabel("升级检查参数"))
        form.addRow("目标 ESXi 版本", self.upgrade_release_combo)
        form.addRow("vSAN 检查", self.upgrade_vsan_combo)
        form.addRow("vCenter 地址", self.upgrade_vcenter_input)
        form.addRow("用户名", self.upgrade_username_input)
        form.addRow("密码", self.upgrade_password_input)
        form.addRow("support bundle", bundle_row)
        form.addRow("客户名称", self.upgrade_customer_input)
        form.addRow("报告名称", self.upgrade_report_title_input)
        form.addRow("报告输出目录", report_row)
        self.upgrade_form = form
        form.setVerticalSpacing(11)
        form.setHorizontalSpacing(16)
        form.setLabelAlignment(Qt.AlignRight | Qt.AlignVCenter)
        card.layout.addLayout(form)
        self.upgrade_start_button = QPushButton("开始升级兼容性检查")
        self.upgrade_start_button.setObjectName("primaryButton")
        self.upgrade_start_button.clicked.connect(self._start_upgrade_compat)
        self.upgrade_cancel_button = QPushButton("取消")
        self.upgrade_cancel_button.setEnabled(False)
        self.upgrade_cancel_button.clicked.connect(self._cancel_upgrade_compat)
        row = QHBoxLayout()
        row.addWidget(self.upgrade_start_button)
        row.addWidget(self.upgrade_cancel_button)
        row.addStretch(1)
        card.layout.addLayout(row)
        card.layout.addWidget(muted_label("两种采集方式共享同一套归一化、VCG、vSAN HCL 和报告逻辑。"))
        card.layout.addStretch(1)
        self._upgrade_collection_changed(0)
        self._upgrade_hcl_import_options_changed()
        self.upgrade_form.setRowVisible(self.upgrade_hcl_mode_combo, False)
        self.upgrade_form.setRowVisible(self.upgrade_hcl_vcg_id_input, False)
        self.upgrade_form.setRowVisible(self.upgrade_hcl_vcg_secret_input, False)
        scroll = QScrollArea()
        scroll.setObjectName("upgradeConfigScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setWidget(card)
        return scroll

    def _upgrade_compat_result_panel(self) -> QWidget:
        card = SectionCard("升级兼容性结果")
        self.upgrade_stage_label = QLabel("等待升级兼容性检查")
        self.upgrade_stage_label.setObjectName("sectionTitle")
        self.upgrade_progress_bar = QProgressBar()
        self.upgrade_progress_bar.setRange(0, 100)
        self.upgrade_status_label = muted_label("导入 HCL 数据并填写检查条件后即可启动。")
        metrics = QGridLayout()
        metrics.setHorizontalSpacing(10)
        metrics.setVerticalSpacing(10)
        self.upgrade_metric_total = MetricCard("设备总数", "0")
        self.upgrade_metric_pass = MetricCard("通过", "0", status="success")
        self.upgrade_metric_fail = MetricCard("不通过", "0", status="danger")
        self.upgrade_metric_unknown = MetricCard("无法确定", "0", status="warning")
        for index, widget in enumerate((self.upgrade_metric_total, self.upgrade_metric_pass, self.upgrade_metric_fail, self.upgrade_metric_unknown)):
            widget.setMinimumHeight(92)
            metrics.addWidget(widget, index // 2, index % 2)
        metrics.setColumnStretch(0, 1)
        metrics.setColumnStretch(1, 1)
        self.upgrade_server_summary = QTextEdit()
        self.upgrade_server_summary.setReadOnly(True)
        self.upgrade_server_summary.setMinimumHeight(72)
        self.upgrade_server_summary.setMaximumHeight(120)
        self.upgrade_device_table = QTableWidget(0, 5)
        self.upgrade_device_table.setHorizontalHeaderLabels(["设备", "类别", "VCG 基础", "vSAN 专项", "处置建议"])
        self._prepare_table(self.upgrade_device_table)
        self.upgrade_device_table.setWordWrap(True)
        self.upgrade_device_table.setMinimumHeight(220)
        header = self.upgrade_device_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        self.upgrade_result_summary = QTextEdit()
        self.upgrade_result_summary.setReadOnly(True)
        self.upgrade_result_summary.setMinimumHeight(84)
        self.upgrade_result_summary.setMaximumHeight(150)
        self.upgrade_open_html_button = QPushButton("打开 HTML 报告")
        self.upgrade_open_html_button.setEnabled(False)
        self.upgrade_open_html_button.clicked.connect(self._open_current_upgrade_html_report)
        card.layout.addWidget(self.upgrade_stage_label)
        card.layout.addWidget(self.upgrade_progress_bar)
        card.layout.addWidget(self.upgrade_status_label)
        card.layout.addLayout(metrics)
        card.layout.addWidget(QLabel("整机型号判定"))
        card.layout.addWidget(self.upgrade_server_summary)
        card.layout.addWidget(self.upgrade_device_table, 1)
        card.layout.addWidget(self.upgrade_result_summary)
        buttons = QHBoxLayout()
        buttons.addWidget(self.upgrade_open_html_button)
        card.layout.addLayout(buttons)
        scroll = QScrollArea()
        scroll.setObjectName("upgradeResultScroll")
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setWidget(card)
        return scroll

    def _risk_center_page(self) -> QWidget:
        return self._new_risk_page(Layout3aMixin._risk_center_page(self))

    def _asset_center_page(self) -> QWidget:
        return self._new_asset_page(Layout3a2Mixin._asset_center_page(self))

    def _history_compare_page(self) -> QWidget:
        return self._new_history_page(Layout3a2Mixin._history_compare_page(self))

    def _report_center_page(self) -> QWidget:
        return self._new_report_page(Layout3a2Mixin._report_center_page(self))

    def _planned_page(self, title: str, message: str) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader(title, "后续版本能力预留。"))
        card = SectionCard("能力预留")
        card.layout.addWidget(status_badge("planned", "后续版本"))
        card.layout.addWidget(muted_label(message))
        card.layout.addWidget(muted_label("当前版本暂未启用 AI、SMTP 或自定义模板运行能力。Word 报告已在报告中心提供。"))
        disabled = QPushButton("功能入口（后续版本）")
        disabled.setEnabled(False)
        card.layout.addWidget(disabled, alignment=Qt.AlignLeft)
        layout.addWidget(card)
        layout.addStretch(1)
        return self._scroll_page(page)

    def _baseline_center_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader("健康基线", "查看本地 vSphere 健康评估基线状态。"))
        card = SectionCard("当前评估基线")
        self.rulepack_status_label = QLabel("可用")
        form = QFormLayout()
        form.addRow("当前基线", QLabel("内置 vSphere 健康评估基线"))
        form.addRow("运行方式", QLabel("本地离线运行"))
        form.addRow("状态", self.rulepack_status_label)
        card.layout.addLayout(form)
        validate = QPushButton("校验评估基线")
        validate.setObjectName("primaryButton")
        validate.clicked.connect(self._validate_rulepack)
        self.rulepack_validation_result = QTextEdit()
        self.rulepack_validation_result.setReadOnly(True)
        self.rulepack_validation_result.setMinimumHeight(120)
        card.layout.addWidget(validate, alignment=Qt.AlignLeft)
        card.layout.addWidget(self.rulepack_validation_result)
        layout.addWidget(card)

        evidence_card = SectionCard("证书与授权核验")
        evidence_card.layout.addWidget(muted_label("展示 vCenter / ESXi 证书与 VMware 授权状态，便于确认环境关键状态已被核对。"))
        self.check_evidence_empty = EmptyState("暂无核验结果", "完成巡检后展示 vCenter / ESXi 证书与 VMware 授权状态。")
        self.check_evidence_list = QListWidget()
        self.check_evidence_list.setObjectName("moduleNav")
        self.check_evidence_list.setSpacing(8)
        self.check_evidence_list.currentRowChanged.connect(self._check_evidence_selection_changed)
        self.check_evidence_detail = QTextEdit()
        self.check_evidence_detail.setReadOnly(True)
        evidence_splitter = QSplitter(Qt.Horizontal)
        evidence_splitter.addWidget(self.check_evidence_list)
        evidence_splitter.addWidget(self.check_evidence_detail)
        evidence_splitter.setSizes([520, 620])
        self.check_evidence_splitter = evidence_splitter
        evidence_card.layout.addWidget(self.check_evidence_empty)
        evidence_card.layout.addWidget(evidence_splitter, 1)
        layout.addWidget(evidence_card, 1)
        layout.addStretch(1)
        return self._scroll_page(page)

    def _settings_page(self) -> QWidget:
        return self._new_settings_page(self._batch2_settings_page())

    def _legacy_settings_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader("系统设置", "保存本地数据库、报告目录和日志分析模型配置档案。"))
        card = SectionCard("本机配置")
        form = QFormLayout()
        form.setLabelAlignment(Qt.AlignRight)
        self.db_path_input = PathLineEdit()
        self.default_report_dir_input = PathLineEdit()
        self.rulepack_path_input = PathLineEdit()
        self.ui_theme_combo = NoWheelComboBox()
        self.ui_theme_combo.setFixedWidth(200)
        self.ui_theme_combo.addItem("深色", "dark")
        self.ui_theme_combo.addItem("浅色", "light")
        self.ui_theme_combo.currentIndexChanged.connect(self._ui_theme_changed)
        form.addRow("界面主题", self.ui_theme_combo)
        form.addRow("数据库路径", self._path_row(self.db_path_input, self._choose_db_path, "选择数据库"))
        form.addRow("报告输出目录", self._path_row(self.default_report_dir_input, self._choose_default_report_dir, "选择目录"))
        card.layout.addLayout(form)
        save = QPushButton("保存配置")
        save.setObjectName("primaryButton")
        save.clicked.connect(self._save_current_config)
        card.layout.addWidget(save, alignment=Qt.AlignLeft)
        layout.addWidget(card)

        rule_card = SectionCard("本地规则与数据")
        rule_form = QFormLayout()
        self.rulepack_status_label = QLabel("未校验")
        rule_form.addRow("规则包路径", self._path_row(self.rulepack_path_input, self._choose_rulepack_path, "选择规则包"))
        rule_form.addRow("当前状态", self.rulepack_status_label)
        rule_card.layout.addLayout(rule_form)
        validate = QPushButton("校验本地规则")
        validate.clicked.connect(self._validate_rulepack)
        self.rulepack_validation_result = QTextEdit()
        self.rulepack_validation_result.setReadOnly(True)
        self.rulepack_validation_result.setMaximumHeight(116)
        self.rulepack_validation_result.setPlaceholderText("校验结果会显示在此处。")
        self.rulepack_validation_result.hide()
        rule_card.layout.addWidget(validate, alignment=Qt.AlignLeft)
        rule_card.layout.addWidget(self.rulepack_validation_result)
        layout.addWidget(rule_card)

        model_settings, self.model_settings_summary_label, self.model_settings_toggle_button, model_detail = self._expandable_section(
            "大模型设置",
            "未配置",
        )
        model_form = QFormLayout()
        model_form.setLabelAlignment(Qt.AlignRight)
        model_form.setVerticalSpacing(8)
        model_form.setHorizontalSpacing(12)
        self.settings_model_profile_combo = NoWheelComboBox()
        self.settings_model_profile_combo.currentIndexChanged.connect(self._settings_profile_changed)
        add_profile = QPushButton("新增")
        add_profile.clicked.connect(self._add_model_profile)
        delete_profile = QPushButton("删除")
        delete_profile.clicked.connect(self._delete_model_profile)
        profile_row = QWidget()
        profile_layout = QHBoxLayout(profile_row)
        profile_layout.setContentsMargins(0, 0, 0, 0)
        profile_layout.addWidget(self.settings_model_profile_combo, 1)
        profile_layout.addWidget(add_profile)
        profile_layout.addWidget(delete_profile)
        self.settings_profile_name_input = QLineEdit()
        self.settings_profile_provider_combo = NoWheelComboBox()
        self.settings_profile_provider_combo.addItem("DeepSeek", DEFAULT_CLOUD_PROVIDER)
        self.settings_profile_provider_combo.addItem("OpenAI Compatible", "openai_compatible")
        self.settings_profile_provider_combo.addItem("本地 Ollama", "ollama")
        self.settings_profile_provider_combo.currentIndexChanged.connect(self._profile_form_changed)
        self.settings_profile_api_url_input = QLineEdit()
        self.settings_profile_api_url_input.textChanged.connect(self._profile_form_changed)
        self.settings_profile_api_key_input = QLineEdit()
        self.settings_profile_api_key_input.setEchoMode(QLineEdit.Password)
        self.settings_profile_api_key_input.setToolTip("API Key 将保存在本机配置中用于后续复用，不会写入报告或日志。")
        self.settings_profile_api_key_input.textChanged.connect(self._profile_form_changed)
        self.settings_profile_timeout_input = QSpinBox()
        self.settings_profile_timeout_input.setRange(5, 300)
        self.settings_profile_timeout_input.setSuffix(" 秒")
        self.settings_profile_timeout_input.valueChanged.connect(self._profile_form_changed)
        self.settings_profile_default_model_combo = NoWheelComboBox()
        self.settings_profile_default_model_combo.setEditable(True)
        self.settings_profile_default_model_combo.currentIndexChanged.connect(self._profile_form_changed)
        self.settings_profile_default_model_combo.editTextChanged.connect(self._profile_form_changed)
        self.settings_profile_name_input.textChanged.connect(self._profile_form_changed)
        refresh_models = QPushButton("刷新模型列表")
        refresh_models.clicked.connect(self._refresh_settings_profile_models)
        self.settings_test_connection_button = QPushButton("测试连接")
        self.settings_test_connection_button.clicked.connect(self._test_cloud_connection)
        set_default = QPushButton("设为默认配置")
        set_default.clicked.connect(self._set_default_model_profile)
        save_model = QPushButton("保存")
        save_model.clicked.connect(self._save_current_config)
        self.settings_profile_status_label = muted_label("未测试")
        self.settings_profile_status_label.setToolTip("")
        model_select_row = QWidget()
        model_select_layout = QHBoxLayout(model_select_row)
        model_select_layout.setContentsMargins(0, 0, 0, 0)
        model_select_layout.addWidget(self.settings_profile_default_model_combo, 1)
        model_select_layout.addWidget(refresh_models)
        action_row = QWidget()
        action_layout = QHBoxLayout(action_row)
        action_layout.setContentsMargins(0, 0, 0, 0)
        action_layout.addWidget(self.settings_test_connection_button)
        action_layout.addWidget(set_default)
        action_layout.addWidget(save_model)
        action_layout.addStretch(1)
        model_form.addRow("配置档案", profile_row)
        model_form.addRow("配置名称", self.settings_profile_name_input)
        model_form.addRow("Provider", self.settings_profile_provider_combo)
        model_form.addRow("API 地址", self.settings_profile_api_url_input)
        model_form.addRow("API Key", self.settings_profile_api_key_input)
        model_form.addRow("", muted_label("API Key 将保存在本机配置中用于后续复用，不会写入报告或日志。"))
        model_form.addRow("超时", self.settings_profile_timeout_input)
        model_form.addRow("模型", model_select_row)
        model_form.addRow("状态", self.settings_profile_status_label)
        model_detail.layout().addLayout(model_form)
        model_detail.layout().addWidget(action_row)
        layout.addWidget(model_settings)

        security, self.security_summary_label, self.security_toggle_button, security_detail = self._expandable_section(
            "安全设置",
            "标准脱敏",
        )
        security_detail.layout().addWidget(muted_label("管理本地管理员密码、日志分析隐私级别和后续密码复杂度要求。"))
        security_form = QFormLayout()
        security_form.setLabelAlignment(Qt.AlignRight)
        self.privacy_level_combo = NoWheelComboBox()
        self.privacy_level_combo.addItem("标准脱敏", "standard")
        self.privacy_level_combo.addItem("严格脱敏", "strict")
        self.privacy_level_combo.addItem("仅本地", "local-only")
        security_form.addRow("隐私级别", self.privacy_level_combo)
        security_detail.layout().addLayout(security_form)
        password_form = QFormLayout()
        password_form.setLabelAlignment(Qt.AlignRight)
        self.current_password_input = QLineEdit()
        self.current_password_input.setEchoMode(QLineEdit.Password)
        self.current_password_input.setPlaceholderText("请输入当前密码")
        self.new_password_input = QLineEdit()
        self.new_password_input.setEchoMode(QLineEdit.Password)
        self.new_password_input.setPlaceholderText("请输入新密码")
        self.confirm_password_input = QLineEdit()
        self.confirm_password_input.setEchoMode(QLineEdit.Password)
        self.confirm_password_input.setPlaceholderText("再次输入新密码")
        password_form.addRow("当前密码", self.current_password_input)
        password_form.addRow("新密码", self.new_password_input)
        password_form.addRow("确认新密码", self.confirm_password_input)
        security_detail.layout().addLayout(password_form)
        change_password = QPushButton("修改密码")
        change_password.setObjectName("primaryButton")
        change_password.clicked.connect(self._change_local_password)
        security_detail.layout().addWidget(change_password, alignment=Qt.AlignLeft)

        policy_form = QFormLayout()
        policy_form.setLabelAlignment(Qt.AlignRight)
        self.password_min_length_input = QSpinBox()
        self.password_min_length_input.setRange(1, 128)
        self.password_require_digit_input = QCheckBox("要求包含数字")
        self.password_require_mixed_case_input = QCheckBox("要求同时包含大写和小写字母")
        self.password_require_special_input = QCheckBox("要求包含特殊字符")
        policy_form.addRow("最小长度", self.password_min_length_input)
        policy_form.addRow("数字", self.password_require_digit_input)
        policy_form.addRow("大小写", self.password_require_mixed_case_input)
        policy_form.addRow("特殊字符", self.password_require_special_input)
        security_detail.layout().addLayout(policy_form)
        save_policy = QPushButton("保存密码策略")
        save_policy.clicked.connect(self._save_password_policy)
        security_detail.layout().addWidget(save_policy, alignment=Qt.AlignLeft)
        layout.addWidget(security)
        layout.addStretch(1)
        return self._scroll_page(page)

    def _license_page(self) -> QWidget:
        return self._new_about_page(self._legacy_license_page())

    def _legacy_license_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(SIZES["page_margin"], 22, SIZES["page_margin"], SIZES["card_padding"])
        layout.setSpacing(SIZES["card_gap"])
        layout.addWidget(PageHeader("关于软件", "查看软件版本、本地运行状态和数据目录信息。"))
        card = SectionCard("软件信息")
        form = QFormLayout()
        form.addRow("运行状态", QLabel(self.auth_service.get_app_status().label))
        form.addRow("软件版本", QLabel(APP_VERSION))
        form.addRow("运行模式", QLabel(runtime_mode()))
        form.addRow("运行日志", QLabel(str(runtime_log_path())))
        form.addRow("设备标识", QLabel("待生成"))
        form.addRow("使用限制", QLabel("无限制"))
        card.layout.addLayout(form)
        log_actions = QHBoxLayout()
        open_logs = QPushButton("打开日志目录")
        open_logs.clicked.connect(self._open_runtime_log_dir)
        copy_log_path = QPushButton("复制日志路径")
        copy_log_path.clicked.connect(self._copy_runtime_log_path)
        log_actions.addWidget(open_logs)
        log_actions.addWidget(copy_log_path)
        log_actions.addStretch(1)
        card.layout.addLayout(log_actions)
        layout.addWidget(card)
        layout.addStretch(1)
        return self._scroll_page(page)

    def _path_row(self, line_edit: QLineEdit, callback, button_text: str) -> QWidget:
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(0, 0, 0, 0)
        button = QPushButton(button_text)
        button.clicked.connect(callback)
        layout.addWidget(line_edit, 1)
        layout.addWidget(button)
        return row

    def _centered_empty_panel(self) -> QWidget:
        panel = QWidget()
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(0, 24, 0, 0)
        layout.addStretch(1)
        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(
            EmptyState(
                "暂无评估数据",
                "完成首次健康评估后，将展示健康状态、风险、资产和报告。",
                button_text="去巡检中心",
                on_click=lambda: self.go_to_module("inspection_center"),
            )
        )
        row.addStretch(1)
        layout.addLayout(row)
        layout.addStretch(3)
        return panel

    def _new_history_table(self, limit: int, compact: bool = False) -> QTableWidget:
        columns = ["时间", "客户", "vCenter", "状态", "健康结论", "风险"] if compact else ["时间", "客户", "vCenter", "状态", "健康结论", "风险", "报告路径"]
        table = QTableWidget(0, len(columns))
        table.setProperty("historyLimit", limit)
        table.setHorizontalHeaderLabels(columns)
        self._prepare_table(table)
        if compact:
            table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        return table

    def _prepare_table(self, table: QTableWidget) -> None:
        from vstacklens.desktop.widgets import RowSeparatorDelegate
        table.setProperty("cardTable", True)
        table.setShowGrid(False)
        table.setItemDelegate(RowSeparatorDelegate(table))
        table.horizontalHeader().setFixedHeight(SIZES["table_header"])
        table.verticalHeader().setMinimumSectionSize(SIZES["table_row"])
        table.verticalHeader().setDefaultSectionSize(SIZES["table_row"])
        for column in range(table.columnCount()):
            if table.horizontalHeaderItem(column): table.horizontalHeaderItem(column).setTextAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        table.setSelectionBehavior(QTableWidget.SelectRows)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setTextElideMode(Qt.ElideNone)
        table.verticalHeader().setVisible(False)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents)

    def _module(self, module_id: str) -> ModuleDescriptor:
        return self.module_descriptors[self.module_index[module_id]]

    def _switch_page(self, index: int) -> None:
        item = self.nav.item(index)
        if item is None or not item.data(Qt.UserRole):
            return
        previous_module = getattr(self, "_active_module", None)
        module = item.data(Qt.UserRole)
        self._active_module = module
        if module == "dashboard":
            self._product_scope_target_id = None
        self._ensure_page(module)
        self.pages.setCurrentIndex(self.module_index[module])
        if (module == "upgrade_compat" and self._upgrade_status_worker is None
                and (not self._upgrade_status_started or self._upgrade_status_scope != self._db_path().resolve())):
            self._refresh_upgrade_hcl_status()
        request = self._desktop_refresh_request()
        worker = self._data_refresh_worker
        pending = self._data_refresh_pending
        if worker or pending:
            needs_refresh = not (pending == request or (
                pending is None and worker and worker.request == request and not worker.isInterruptionRequested()
            ))
        else:
            needs_refresh = request != self._data_refresh_last
        # A live inspection writes repeatedly.  A page switch must not turn
        # each intermediate DB version into a full historical reconstruction.
        active_inspection = self._inspection_is_running()
        last = self._data_refresh_last
        if active_inspection and last is not None and request.scope == last.scope:
            from dataclasses import replace
            if replace(request, db_signature=last.db_signature) == last:
                needs_refresh = False
        # Files can be added to the report directory without a DB change.
        # Rescan asynchronously on entry, while keeping the page responsive.
        if (not needs_refresh and not active_inspection and module == "report_center" and previous_module != module
                and worker is None and pending is None and self._data_refresh_last is not None):
            self._request_report_scan(request)
        if needs_refresh:
            self._refresh_all_data()
        elif self._overview is None:
            self.current_object_label.setText("正在加载当前环境的本地数据…")
        else:
            self._update_current_object_bar()
        self._localize_visible_text()
        self._queue_resize_layout()
        self._update_global_run_chip()

    def go_to_module(self, module_id: str) -> None:
        self.nav.setCurrentRow(self.nav_rows[module_id])

    def _inspection_is_running(self) -> bool:
        if self._running or any(self.__dict__.get(name) is not None for name in ('_deep_worker', '_bp_worker')):
            return True
        return any(worker is not None and worker.isRunning()
                   for worker in (self.batch_worker, getattr(self, 'plan_worker', None)))

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._queue_resize_layout()

    def _queue_resize_layout(self) -> None:
        timer = self.__dict__.get('_resize_layout_timer')
        if timer is not None:
            timer.start(0)

    def _apply_resize_layout(self) -> None:
        if hasattr(self, "pages"):
            self._resize_standard_columns()
        if (getattr(self, '_active_module', '') == 'inspection_center'
                and hasattr(self, 'inspection_pages') and self.inspection_pages.currentIndex() == 3
                and hasattr(self, 'plan_list')):
            self._resize_plan_columns()
        if hasattr(self, "nav_spacer"):
            self._resize_navigation()

    def _refresh_theme_icons(self, *args) -> None:
        from vstacklens.desktop.navigation_icons import navigation_icon

        if not hasattr(self, "nav"):
            return
        for index in range(self.nav.count()):
            item = self.nav.item(index)
            module = item.data(Qt.UserRole)
            if module:
                item.setIcon(navigation_icon(module, index == self.nav.currentRow()))
        if hasattr(self, "current_object_label"):
            self._update_current_object_bar()
        task_icon = self.__dict__.get("standard_task_icon")
        if task_icon is not None:
            size = SIZES["task_icon"]
            task_icon.setPixmap(navigation_icon("vcenter_management", size=size).pixmap(size, size))
        self._refresh_certificate_colors()
        self._sync_sidebar_theme()

    def _refresh_certificate_colors(self):
        widget=self.__dict__.get('dashboard_certificate_list')
        if widget is None:return
        for index,row in enumerate(getattr(self,'_certificate_detail_rows',[])[:widget.count()]):
            item=widget.item(index)
            if item is not None:item.setForeground(QColor(COLORS['subtext'] if row.get('status')=='资料不足' else COLORS.get(row['risk_level'],COLORS['text'])))

    def _resize_navigation(self):
        from vstacklens.desktop.navigation_icons import group_geometry
        if hasattr(self, "sidebar"):
            self.sidebar.setFixedWidth(SIZES["sidebar"] if self.width() >= 1200 else 196)
        available = self.nav.viewport().height() - 2
        headings = [self.nav.item(i) for i in range(self.nav.count()) if not self.nav.item(i).data(Qt.UserRole) and self.nav.item(i) is not self.nav_spacer]
        normal = [max(group_geometry(item.font())[4], 28) for item in headings]
        count = len(self.nav_rows)
        compact = available < sum(normal) + count * SIZES["navigation_row"]
        heights = [max(group_geometry(item.font(), n==0)[4], 20) for n,item in enumerate(headings)] if compact else normal
        row_height = max(29, min(SIZES["navigation_compact"], (available-sum(heights))//count)) if compact else SIZES["navigation_row"]
        for index in range(self.nav.count()):
            item = self.nav.item(index)
            if item.data(Qt.UserRole): item.setSizeHint(QSize(180, row_height))
        for item,height in zip(headings,heights):item.setSizeHint(QSize(180,height))
        remaining=max(0,available-sum(heights)-count*row_height)
        self.nav_spacer.setHidden(remaining<SIZES["navigation_compact"])
        self.nav_spacer.setSizeHint(QSize(0,remaining))

    def eventFilter(self, watched, event):
        from PySide6.QtCore import QEvent,QTimer
        if hasattr(self,"nav") and watched is self.nav.viewport() and event.type()==QEvent.Resize:
            self._queue_resize_layout()
        return super().eventFilter(watched,event)

    def _open_risk_center(self, risk_level: str | None = None) -> None:
        self.go_to_module("risk_center")
        if risk_level and hasattr(self, "risk_level_filter"):
            self.risk_level_filter.setCurrentText(risk_level)
            self._populate_risk_table()

    def _open_non_reported(self) -> None:
        self.go_to_module("risk_center")
        self.risk_non_reported.setChecked(True)

    def _refresh_risk_items(self) -> None:
        self._risk_items = [item for item in self._all_risk_items
                            if self.risk_non_reported.isChecked() or not item.non_report_reason]
        self._populate_risk_table()

    @staticmethod
    def _caliber_label(item) -> str:
        caliber = getattr(item, "customer_caliber", {}) or {}
        if caliber.get("state") == "legacy":
            return "早期巡检"
        return ui_text((caliber.get("health") or {}).get("label") or "早期巡检")

    @staticmethod
    def _dashboard_health_status_key(label: str) -> str:
        text = ui_text(label).strip()
        if text in {"健康", "正常"}:
            return "success"
        if text in {"关注", "存在整改事项", "需要关注", "评估受限", "历史状态未记录", "早期巡检"}:
            return "warning"
        if text in {"危险", "高风险", "异常"}:
            return "danger"
        return "unknown"

    def _toggle_certificate_detail(self) -> None:
        if not self.dashboard_certificate_toggle.isEnabled():
            return
        shown = not self.dashboard_certificate_detail.isVisible()
        self.dashboard_certificate_detail.setVisible(shown)
        self.dashboard_certificate_toggle.setText("收起核验明细" if shown else "查看核验明细")

    def _load_saved_config(self) -> None:
        cfg = self.service.load_config()
        self.ui_theme_combo.blockSignals(True)
        self.ui_theme_combo.setCurrentIndex(max(0, self.ui_theme_combo.findData(cfg.ui_theme)))
        self.ui_theme_combo.blockSignals(False)
        apply_application_theme(QApplication.instance(), cfg.ui_theme)
        self.vcenter_input.setText(cfg.vcenter)
        self.username_input.setText(cfg.username)
        self._customer_draft = ""
        self.customer_input.setText(self._customer_draft)
        self._update_report_name_preview()
        self.site_input.setText(cfg.site_name or DEFAULT_SITE_NAME)
        self.report_dir_input.set_path_value(str(cfg.report_output_dir))
        self._model_profiles = [item.normalized() for item in cfg.model_config_profiles]
        self._cloud_connection_test_ok = False
        self._cloud_connection_test_fingerprint = ""
        self.default_report_dir_input.set_path_value(str(cfg.report_output_dir))
        self.db_path_input.set_path_value(str(cfg.db_path))
        self.rulepack_path_input.set_path_value(str(cfg.rulepack_path))
        self.privacy_level_combo.setCurrentIndex(max(0, self.privacy_level_combo.findData(cfg.security_privacy_level)))
        self._reload_settings_profiles()
        self._refresh_security_summary()
        self._load_security_settings()

    def _ui_theme_changed(self, *_args: object) -> None:
        theme = str(self.ui_theme_combo.currentData() or "light")
        apply_application_theme(QApplication.instance(), theme)
        # Persist only the theme alongside already-saved settings. Do not save
        # unrelated edits currently present in the desktop form.
        cfg = self.service.load_config()
        cfg.ui_theme = theme
        self.service.save_config(cfg)

    def _current_config(self) -> DesktopInspectionConfig:
        report_dir_text = self.report_dir_input.path_value() or self.default_report_dir_input.path_value()
        return DesktopInspectionConfig(
            vcenter=self.vcenter_input.text(),
            username=self.username_input.text(),
            password=self.password_input.text(),
            port=443,
            ssl_no_verify=not tls_policy.verify_peer_certificate(),
            customer_name=self.customer_input.text(),
            site_name=self.site_input.text() or DEFAULT_SITE_NAME,
            environment_id=self._inspection_environment_id,
            report_title=self.report_title_input.text(),
            report_output_dir=Path(report_dir_text or DesktopInspectionConfig().report_output_dir),
            db_path=Path(self.db_path_input.path_value() or DesktopInspectionConfig().db_path),
            rulepack_path=Path(self.rulepack_path_input.path_value() or DesktopInspectionConfig().rulepack_path),
            ui_theme=str(self.ui_theme_combo.currentData() or "light"),
        )

    def _settings_config(self) -> DesktopInspectionConfig:
        cfg = self._current_config()
        self._sync_current_profile_to_state()
        return DesktopInspectionConfig(
            vcenter=cfg.vcenter,
            username=cfg.username,
            password=cfg.password,
            port=443,
            ssl_no_verify=not tls_policy.verify_peer_certificate(),
            customer_name=cfg.customer_name,
            site_name=cfg.site_name,
            report_title=cfg.report_title,
            report_output_dir=Path(self.default_report_dir_input.path_value() or cfg.report_output_dir),
            db_path=cfg.db_path,
            rulepack_path=cfg.rulepack_path,
            model_config_profiles=[item.normalized() for item in self._model_profiles],
            security_privacy_level=str(self.privacy_level_combo.currentData() or "standard"),
            ui_theme=cfg.ui_theme,
        )

    def _current_log_analysis_config(self) -> LogAnalysisConfig:
        report_dir_text = self.log_report_dir_input.path_value() or self.default_report_dir_input.path_value()
        selected_profile = self._selected_log_profile()
        cloud_enabled = self.log_cloud_enabled_input.isChecked()
        local_only = self._current_privacy_level() == "local-only"
        if local_only or selected_profile is None or not selected_profile.api_key.strip() or not selected_profile.api_url.strip():
            cloud_enabled = False
        selected_model = self.log_model_input.currentData() or self.log_model_input.currentText() or (selected_profile.default_model if selected_profile else "")
        return LogAnalysisConfig(
            support_bundle_path=Path(self.log_bundle_input.path_value() or ""),
            problem_description=self.log_problem_input.toPlainText(),
            customer_name=self.log_customer_input.text(),
            report_title=self.log_report_title_input.text(),
            report_output_dir=Path(report_dir_text or DesktopInspectionConfig().report_output_dir),
            db_path=Path(self.db_path_input.path_value() or DesktopInspectionConfig().db_path),
            cloud_assist_enabled=cloud_enabled,
            cloud_provider=selected_profile.provider if selected_profile else DEFAULT_CLOUD_PROVIDER,
            cloud_api_url=selected_profile.api_url if selected_profile else "",
            cloud_model_name=str(selected_model or ""),
            cloud_api_key=selected_profile.api_key if selected_profile else "",
            cloud_timeout_seconds=selected_profile.timeout_seconds if selected_profile else 60,
        )

    def _sync_upgrade_customer(self):
        if hasattr(self, 'upgrade_customer_input'):
            from vstacklens.desktop.field_scope import sync_upgrade_customer
            sync_upgrade_customer(self)

    def _current_upgrade_compat_config(self) -> UpgradeCompatConfig:
        from vstacklens.application.upgrade_compat_service import upgrade_catalog_environment

        report_dir = self.upgrade_report_dir_input.path_value() or self.default_report_dir_input.path_value() or "out"
        mode = str(self.upgrade_collection_combo.currentData() or "vcenter")
        address = self.upgrade_vcenter_input.text()
        selected = next(
            (env for env in self._environment_archives if env.environment_id == self._environment_id), None
        )
        return UpgradeCompatConfig(
            collection_mode=mode,
            target_release=str(
                self.upgrade_release_combo.currentData() or self.upgrade_release_combo.currentText() or ""
            ),
            vsan_check_mode=str(self.upgrade_vsan_combo.currentData() or "auto"),
            customer_name=self.upgrade_customer_input.text(),
            report_title=self.upgrade_report_title_input.text(),
            report_dir=Path(report_dir),
            db_path=self._compat_db_path(),
            vcenter_host=address,
            username=self.upgrade_username_input.text(),
            password=self.upgrade_password_input.text(),
            ssl_verify=tls_policy.verify_peer_certificate(),
            bundle_path=Path(self.upgrade_bundle_input.path_value() or ""),
            catalog_environment=upgrade_catalog_environment(mode, address, selected),
        )

    def _upgrade_collection_changed(self, _index: int) -> None:
        if not hasattr(self, "upgrade_form"):
            return
        vcenter_mode = str(self.upgrade_collection_combo.currentData() or "vcenter") == "vcenter"
        for widget in (self.upgrade_vcenter_input, self.upgrade_username_input, self.upgrade_password_input):
            self.upgrade_form.setRowVisible(widget, vcenter_mode)
        self.upgrade_form.setRowVisible(self.upgrade_bundle_input.parentWidget(), not vcenter_mode)

    def _upgrade_hcl_import_options_changed(self, _index: int | None = None) -> None:
        if not hasattr(self, "upgrade_hcl_mode_combo"):
            return
        online = str(self.upgrade_hcl_mode_combo.currentData() or "local") == "online"
        source = str(self.upgrade_hcl_source_combo.currentData() or "both")
        needs_vcg_credentials = online and source in {"vcg", "both"}
        self.upgrade_form.setRowVisible(self.upgrade_hcl_path_input.parentWidget(), not online)
        self.upgrade_form.setRowVisible(self.upgrade_hcl_vcg_id_input, needs_vcg_credentials)
        self.upgrade_form.setRowVisible(self.upgrade_hcl_vcg_secret_input, needs_vcg_credentials)
        self.upgrade_hcl_choose_button.setEnabled(not online)
        self.upgrade_hcl_path_input.setEnabled(not online)
        self.upgrade_hcl_mode_combo.setToolTip(
            "在线下载写入本机应用数据目录，VCG 凭据仅用于本次下载。" if online else ""
        )
        self.upgrade_hcl_path_input.setPlaceholderText({
            "both": "选择两份 HCL JSON 所在目录",
            "vcg": "选择 vcg-bundle.json",
            "vsan": "选择 vsan-all.json",
        }.get(source, "选择 HCL JSON 文件"))

    def _choose_upgrade_hcl_source(self) -> None:
        source = str(self.upgrade_hcl_source_combo.currentData() or "both")
        if source == "both":
            path = QFileDialog.getExistingDirectory(self, "选择包含 VCG 与 vSAN HCL JSON 的目录", self.upgrade_hcl_path_input.path_value() or ".")
        else:
            path, _ = QFileDialog.getOpenFileName(self, "选择 HCL JSON 文件", self.upgrade_hcl_path_input.path_value() or ".", "HCL JSON (*.json *.json.gz);;所有文件 (*)")
        if path:
            self.upgrade_hcl_path_input.set_path_value(path)

    def _start_upgrade_hcl_import(self) -> None:
        if self.upgrade_hcl_import_worker is not None:
            return
        source = str(self.upgrade_hcl_source_combo.currentData() or "both")
        online = str(self.upgrade_hcl_mode_combo.currentData() or "local") == "online"
        selected_text = self.upgrade_hcl_path_input.path_value().strip()
        if not online and not selected_text:
            QMessageBox.warning(self, "HCL 数据导入", "请选择本地 HCL JSON 文件或目录。")
            return
        if online and source in {"vcg", "both"} and (not self.upgrade_hcl_vcg_id_input.text().strip() or not self.upgrade_hcl_vcg_secret_input.text()):
            QMessageBox.warning(self, "HCL 数据导入", "在线下载 VCG 需要填写 Client ID 和 Client Secret。")
            return
        self.upgrade_hcl_import_button.setEnabled(False)
        self.upgrade_start_button.setEnabled(False)
        self.upgrade_cancel_button.setEnabled(False)
        self.upgrade_hcl_import_status.setText("正在导入兼容性数据")
        self.upgrade_hcl_import_status.show()
        self.upgrade_hcl_import_worker = UpgradeHclImportWorker(
            self.service,
            db_path=self._compat_db_path(),
            source=source,
            file_path=Path(selected_text) if selected_text else None,
            online=online,
            vcg_client_id=self.upgrade_hcl_vcg_id_input.text().strip(),
            vcg_client_secret=self.upgrade_hcl_vcg_secret_input.text(),
        )
        self.upgrade_hcl_import_worker.progress.connect(self._upgrade_hcl_import_progress)
        self.upgrade_hcl_import_worker.completed.connect(self._upgrade_hcl_import_completed)
        self.upgrade_hcl_import_worker.failed.connect(self._upgrade_hcl_import_failed)
        self.upgrade_hcl_import_worker.finished.connect(self._upgrade_hcl_import_finished)
        self.upgrade_hcl_import_worker.start()

    def _upgrade_hcl_import_progress(self, progress: UpgradeCompatProgress) -> None:
        self.upgrade_hcl_import_status.setText(f"{progress.percent}% {progress.message}")

    def _upgrade_hcl_import_completed(self, imported: dict[str, str]) -> None:
        self.upgrade_hcl_vcg_secret_input.clear()
        self.upgrade_hcl_import_status.clear()
        self.upgrade_hcl_import_status.hide()
        self._refresh_upgrade_hcl_status()

    def _upgrade_hcl_import_failed(self, error: str) -> None:
        reason = next(iter(friendly_error_message(error).splitlines()), "")
        self.upgrade_hcl_import_status.setText("兼容性数据导入失败" + (f"：{reason}" if reason else ""))
        self.upgrade_hcl_import_status.show()
        QMessageBox.warning(self, "HCL 数据导入失败", friendly_error_message(error))

    def _upgrade_hcl_import_finished(self) -> None:
        if self.upgrade_hcl_import_worker is not None:
            self.upgrade_hcl_import_worker.deleteLater()
            self.upgrade_hcl_import_worker = None
        self.upgrade_hcl_import_button.setEnabled(True)
        self._refresh_upgrade_hcl_status()

    def _refresh_upgrade_hcl_status(self) -> None:
        if not hasattr(self, "upgrade_release_combo"):
            return
        if self._batch_closing:
            return
        self._upgrade_status_started = True
        self.upgrade_hcl_status_label.setText("正在检查本地兼容性数据")
        self.upgrade_hcl_status_label.show()
        self.upgrade_start_button.setEnabled(False)
        if self._upgrade_status_worker is not None:
            self._upgrade_status_pending = True
            return
        primary, compat = self._db_path().resolve(), self._compat_db_path().resolve()
        worker = UpgradeDataStatusWorker(copy(self.service), primary, compat, self)
        self._upgrade_status_worker = worker
        worker.completed.connect(self._upgrade_status_completed)
        worker.failed.connect(self._upgrade_status_failed)
        worker.finished.connect(self._upgrade_status_finished)
        worker.start()

    def _upgrade_status_completed(self, state, releases) -> None:
        worker = self.sender()
        if worker is not self._upgrade_status_worker or self._batch_closing:
            return
        if worker.primary != self._db_path().resolve():
            self._upgrade_status_pending = True
            return
        self._upgrade_status_scope = worker.primary
        self._apply_upgrade_hcl_status(state, releases)

    def _upgrade_status_failed(self, error: str) -> None:
        worker = self.sender()
        if worker is self._upgrade_status_worker and not self._batch_closing:
            if worker.primary != self._db_path().resolve():
                self._upgrade_status_pending = True
                return
            self._upgrade_status_started = False
            reason = next(iter(hide_rule_ids(error).splitlines()), "")
            self.upgrade_hcl_status_label.setText("无法读取兼容性数据" + (f"：{reason}" if reason else ""))
            self.upgrade_hcl_status_label.show()

    def _upgrade_status_finished(self, worker=None) -> None:
        from shiboken6 import isValid
        worker = worker or self.sender()
        if worker is None or not isValid(worker):
            return
        if not worker.wait(0):
            QTimer.singleShot(10, self, lambda source=worker: self._upgrade_status_finished(source))
            return
        if worker is self._upgrade_status_worker:
            self._upgrade_status_worker = None
            pending = self._upgrade_status_pending
            self._upgrade_status_pending = False
            if pending and not self._batch_closing:
                self._refresh_upgrade_hcl_status()
        worker.deleteLater()

    def _apply_upgrade_hcl_status(self, state, releases) -> None:
        sources = state["sources"]
        dates = (
            self._set_upgrade_status_badge(self.upgrade_vcg_badge, "VCG", sources["vcg"]),
            self._set_upgrade_status_badge(self.upgrade_vsan_badge, "vSAN HCL", sources["vsan_hcl"]),
        )
        if "_nov_upgrade_hcl" in self.__dict__:
            self._nov_set_upgrade_hcl_dates(dates)
        imported = sum(bool(item.get("available")) for item in sources.values())
        hint = {0: "请先导入兼容性数据。", 1: "部分检查缺少兼容性数据。"}.get(imported, "")
        self.upgrade_hcl_status_label.setText(hint)
        self.upgrade_hcl_status_label.setVisible(bool(hint))
        current = self.upgrade_release_combo.currentData() or self.upgrade_release_combo.currentText()
        self.upgrade_release_combo.blockSignals(True)
        self.upgrade_release_combo.clear()
        for release in releases:
            self.upgrade_release_combo.addItem(release, release)
        if current:
            index = self.upgrade_release_combo.findData(current)
            if index >= 0: self.upgrade_release_combo.setCurrentIndex(index)
        elif releases:
            preferred = next((item for item in ("ESXi 8.0 U3", "ESXi 8.0 U2") if item in releases), releases[0])
            self.upgrade_release_combo.setCurrentIndex(self.upgrade_release_combo.findData(preferred))
        self.upgrade_release_combo.blockSignals(False)
        self.upgrade_release_combo.setEnabled(True)
        self.upgrade_start_button.setEnabled(bool(state["can_run"]))
        if not releases:
            self.upgrade_release_combo.setToolTip("请使用本页的“导入 / 更新 HCL 数据”完成首次导入。")

    def _set_upgrade_status_badge(self, badge: QLabel, label: str, item: dict[str, object]) -> str | None:
        badge.setProperty("status", "unknown")
        date = None
        stamp = item.get("json_updated_time")
        if not item.get("available"):
            badge.setText(f"{label} 未导入")
            badge.setToolTip("")
        else:
            try:
                date = datetime.strptime(material_date(stamp), "%Y-%m-%d").date().isoformat()
            except ValueError:
                pass
            parts = [label]
            if item.get("record_count") is not None:
                parts.append(f"{item['record_count']} 条")
            if date:
                parts.append(f"{date} 更新")
            badge.setText(" · ".join(parts))
            badge.setToolTip(f"原始更新时间：{stamp}" if date else "原始更新时间未记录")
        badge.style().unpolish(badge)
        badge.style().polish(badge)
        return date

    def _current_cloud_model_config(self) -> CloudModelConfig:
        self._sync_current_profile_to_state()
        profile = self._selected_settings_profile()
        return CloudModelConfig(
            provider=profile.provider if profile else DEFAULT_CLOUD_PROVIDER,
            api_url=profile.api_url if profile else DEFAULT_CLOUD_API_URL,
            model_name=profile.default_model if profile else DEFAULT_CLOUD_MODEL,
            api_key=profile.api_key if profile else "",
            timeout_seconds=profile.timeout_seconds if profile else 60,
        )

    def _cloud_config_fingerprint(self, config: CloudModelConfig | None = None) -> str:
        cfg = (config or self._current_cloud_model_config()).normalized()
        material = json.dumps(
            {
                "provider": cfg.provider,
                "api_url": cfg.api_url,
                "model_name": cfg.model_name,
                "api_key": cfg.api_key,
                "timeout_seconds": cfg.timeout_seconds,
            },
            ensure_ascii=False,
            sort_keys=True,
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def _cloud_config_changed(self, *_args: object) -> None:
        self._cloud_connection_test_ok = False
        self._cloud_connection_test_fingerprint = ""
        if not hasattr(self, "log_cloud_status_label"):
            return
        self._refresh_settings_model_summary()
        self._reload_log_analysis_profiles()

    def _test_cloud_connection(self) -> None:
        self._sync_current_profile_to_state()
        profile = self._selected_settings_profile()
        if profile is None:
            return
        config = self._current_cloud_model_config().normalized()
        if not config.api_url:
            self._cloud_connection_test_ok = False
            self.settings_profile_status_label.setText("未连接")
            self.settings_profile_status_label.setToolTip("请填写 API 地址。")
            return
        if not config.model_name:
            self._cloud_connection_test_ok = False
            self.settings_profile_status_label.setText("未连接")
            self.settings_profile_status_label.setToolTip("请填写模型名称。")
            return
        if not config.api_key:
            self._cloud_connection_test_ok = False
            self.settings_profile_status_label.setText("未连接")
            self.settings_profile_status_label.setToolTip("请填写 API Key。")
            return
        self.settings_test_connection_button.setEnabled(False)
        self.settings_profile_status_label.setText("未测试")
        self.settings_profile_status_label.setToolTip("正在测试模型连接。")
        self.cloud_test_worker = CloudConnectionTestWorker(config)
        self.cloud_test_worker.completed.connect(self._cloud_connection_test_completed)
        self.cloud_test_worker.finished.connect(self._cloud_connection_test_finished)
        self.cloud_test_worker.start()

    def _cloud_connection_test_completed(self, result: object) -> None:
        ok = bool(getattr(result, "ok", False))
        profile = self._selected_settings_profile()
        if profile is None:
            return
        timestamp = self._now_status_timestamp()
        if ok:
            self._cloud_connection_test_ok = True
            self._cloud_connection_test_fingerprint = self._cloud_config_fingerprint()
            profile.connection_status = "connected"
            profile.connection_checked_at = timestamp
            self.settings_profile_status_label.setText(self._format_profile_status(profile))
            self.settings_profile_status_label.setToolTip("")
            self._refresh_settings_model_summary()
            self._reload_log_analysis_profiles()
            self._persist_settings_config()
            return
        self._cloud_connection_test_ok = False
        self._cloud_connection_test_fingerprint = ""
        profile.connection_status = "disconnected"
        profile.connection_checked_at = timestamp
        reason = sanitize_cloud_error(getattr(result, "fallback_reason", "连接失败"), profile.api_key)
        self.settings_profile_status_label.setText(self._format_profile_status(profile))
        self.settings_profile_status_label.setToolTip(hide_rule_ids(reason))
        self._refresh_settings_model_summary()
        self._reload_log_analysis_profiles()
        self._persist_settings_config()

    def _cloud_connection_test_finished(self) -> None:
        if hasattr(self, "settings_test_connection_button"):
            self.settings_test_connection_button.setEnabled(True)
        if self.cloud_test_worker is not None:
            self.cloud_test_worker.deleteLater()
            self.cloud_test_worker = None

    def _expandable_section(self, title: str, summary_text: str) -> tuple[SectionCard, QLabel, QPushButton, QWidget]:
        card = SectionCard(title)
        summary = muted_label(summary_text)
        toggle = QPushButton("展开配置")
        toggle.setProperty("expandToggle", True)
        detail = QWidget()
        detail_layout = QVBoxLayout(detail)
        detail_layout.setContentsMargins(0, 6, 0, 0)
        detail_layout.setSpacing(10)
        detail.setVisible(False)
        row = QHBoxLayout()
        row.addWidget(summary, 1)
        row.addWidget(toggle)
        card.layout.addLayout(row)

        def on_toggle() -> None:
            expanded = not detail.isVisible()
            detail.setVisible(expanded)
            toggle.setText("收起配置" if expanded else "展开配置")

        toggle.clicked.connect(on_toggle)
        card.layout.addWidget(detail)
        return card, summary, toggle, detail

    def _ensure_model_profiles(self) -> None:
        if self._model_profiles:
            return
        self._model_profiles = [
            ModelConfigProfile(
                profile_id="default",
                profile_name="默认模型配置",
                provider=DEFAULT_CLOUD_PROVIDER,
                api_url=DEFAULT_CLOUD_API_URL,
                default_model=DEFAULT_CLOUD_MODEL,
                available_models=[DEFAULT_CLOUD_MODEL],
                is_default=True,
            ).normalized()
        ]

    def _format_status_timestamp(self, value: str) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        if "T" in text:
            text = text.replace("T", " ")
        return text[:16]

    def _now_status_timestamp(self) -> str:
        return datetime.now().strftime("%Y-%m-%d %H:%M")

    def _format_profile_status(self, profile: ModelConfigProfile | None) -> str:
        if profile is None:
            return "未测试"
        timestamp = self._format_status_timestamp(profile.connection_checked_at)
        status = profile.connection_status
        if status == "connected":
            return f"已连接 · {timestamp}" if timestamp else "已连接"
        if status == "refresh_failed":
            return f"刷新失败 · {timestamp}" if timestamp else "刷新失败"
        if status == "disconnected":
            return f"未连接 · {timestamp}" if timestamp else "未连接"
        return f"未测试 · {timestamp}" if timestamp else "未测试"

    def _current_privacy_level(self) -> str:
        if not hasattr(self, "privacy_level_combo"):
            return "standard"
        return str(self.privacy_level_combo.currentData() or "standard")

    def _selected_settings_profile(self) -> ModelConfigProfile | None:
        index = self.settings_model_profile_combo.currentIndex() if hasattr(self, "settings_model_profile_combo") else -1
        if 0 <= index < len(self._model_profiles):
            return self._model_profiles[index]
        return None

    def _selected_log_profile(self) -> ModelConfigProfile | None:
        profile_id = str(self.log_model_profile_combo.currentData() or "") if hasattr(self, "log_model_profile_combo") else ""
        for profile in self._model_profiles:
            if profile.profile_id == profile_id:
                return profile
        return None

    def _sync_current_profile_to_state(self) -> None:
        if self._model_profile_form_loading or not hasattr(self, "settings_model_profile_combo"):
            return
        index = self.settings_model_profile_combo.currentIndex()
        if not (0 <= index < len(self._model_profiles)):
            return
        current = self._model_profiles[index]
        api_key_text = self.settings_profile_api_key_input.text().strip()
        self._model_profiles[index] = ModelConfigProfile(
            profile_id=current.profile_id,
            profile_name=self.settings_profile_name_input.text().strip() or current.profile_name,
            provider=str(self.settings_profile_provider_combo.currentData() or DEFAULT_CLOUD_PROVIDER),
            api_url=self.settings_profile_api_url_input.text().strip() or current.api_url,
            api_key=api_key_text if api_key_text else current.api_key,
            timeout_seconds=self.settings_profile_timeout_input.value(),
            default_model=self.settings_profile_default_model_combo.currentText().strip() or current.default_model,
            available_models=list(current.available_models),
            connection_status=current.connection_status,
            connection_checked_at=current.connection_checked_at,
            is_default=current.is_default,
        ).normalized()

    def _load_profile_to_form(self, profile: ModelConfigProfile | None) -> None:
        self._model_profile_form_loading = True
        try:
            if profile is None:
                self.settings_profile_name_input.clear()
                self.settings_profile_provider_combo.setCurrentIndex(0)
                self.settings_profile_api_url_input.clear()
                self.settings_profile_api_key_input.clear()
                self.settings_profile_api_key_input.setPlaceholderText("未保存")
                self.settings_profile_timeout_input.setValue(60)
                self.settings_profile_default_model_combo.clear()
                self.settings_profile_status_label.setText("未测试")
                self.settings_profile_status_label.setToolTip("")
                return
            self.settings_profile_name_input.setText(profile.profile_name)
            self.settings_profile_provider_combo.setCurrentIndex(max(0, self.settings_profile_provider_combo.findData(profile.provider)))
            self.settings_profile_api_url_input.setText(profile.api_url)
            self.settings_profile_api_key_input.clear()
            self.settings_profile_api_key_input.setPlaceholderText("已保存，留空则不修改" if profile.api_key else "请输入 API Key")
            self.settings_profile_timeout_input.setValue(profile.timeout_seconds)
            self._populate_model_combo(self.settings_profile_default_model_combo, profile.available_models, profile.default_model)
            self.settings_profile_status_label.setText(self._format_profile_status(profile))
            self.settings_profile_status_label.setToolTip("")
        finally:
            self._model_profile_form_loading = False

    def _populate_model_combo(self, combo: QComboBox, models: list[str], selected: str) -> None:
        combo.blockSignals(True)
        combo.clear()
        values = [item for item in models if item]
        if selected and selected not in values:
            values.insert(0, selected)
        for item in dict.fromkeys(values):
            combo.addItem(item, item)
        if combo.isEditable():
            combo.setEditText(selected or (values[0] if values else ""))
        else:
            combo.setCurrentIndex(max(0, combo.findData(selected))) if values else combo.setCurrentIndex(-1)
        combo.blockSignals(False)

    def _reload_settings_profiles(self) -> None:
        self._ensure_model_profiles()
        selected_id = str(self.settings_model_profile_combo.currentData() or "") if hasattr(self, "settings_model_profile_combo") else ""
        self.settings_model_profile_combo.blockSignals(True)
        self.settings_model_profile_combo.clear()
        for profile in self._model_profiles:
            self.settings_model_profile_combo.addItem(profile.profile_name, profile.profile_id)
        target_id = selected_id or next((item.profile_id for item in self._model_profiles if item.is_default), self._model_profiles[0].profile_id)
        self.settings_model_profile_combo.setCurrentIndex(max(0, self.settings_model_profile_combo.findData(target_id)))
        self.settings_model_profile_combo.blockSignals(False)
        self._load_profile_to_form(self._selected_settings_profile())
        self._refresh_settings_model_summary()

    def _reload_log_analysis_profiles(self) -> None:
        if 'log_analysis' in self._lazy_page_factories:
            return
        self._ensure_model_profiles()
        selected_id = str(self.log_model_profile_combo.currentData() or "") if hasattr(self, "log_model_profile_combo") else ""
        self.log_model_profile_combo.blockSignals(True)
        self.log_model_profile_combo.clear()
        for profile in self._model_profiles:
            self.log_model_profile_combo.addItem(profile.profile_name, profile.profile_id)
        target_id = selected_id or next((item.profile_id for item in self._model_profiles if item.is_default), self._model_profiles[0].profile_id)
        self.log_model_profile_combo.setCurrentIndex(max(0, self.log_model_profile_combo.findData(target_id)))
        self.log_model_profile_combo.blockSignals(False)
        self._log_cloud_selection_changed()

    def _refresh_settings_model_summary(self) -> None:
        profile = next((item for item in self._model_profiles if item.is_default), self._selected_settings_profile())
        if profile is None:
            self.model_settings_summary_label.setText("未配置")
            return
        summary = f"{profile.profile_name} / {profile.default_model or '未设置模型'}\n{self._format_profile_status(profile)}"
        self.model_settings_summary_label.setText(summary)

    def _refresh_security_summary(self) -> None:
        label = {
            "standard": "标准脱敏",
            "strict": "严格脱敏",
            "local-only": "仅本地",
        }.get(self._current_privacy_level(), "标准脱敏")
        self.security_summary_label.setText(label)

    def _settings_profile_changed(self, _index: int) -> None:
        self._load_profile_to_form(self._selected_settings_profile())

    def _profile_form_changed(self, *_args: object) -> None:
        if self._model_profile_form_loading:
            return
        self._sync_current_profile_to_state()
        self._refresh_settings_model_summary()
        self._reload_log_analysis_profiles()

    def _add_model_profile(self) -> None:
        self._sync_current_profile_to_state()
        next_index = len(self._model_profiles) + 1
        profile = ModelConfigProfile(
            profile_id=f"profile-{next_index}",
            profile_name=f"模型配置 {next_index}",
            provider=DEFAULT_CLOUD_PROVIDER,
            api_url=DEFAULT_CLOUD_API_URL,
            default_model=DEFAULT_CLOUD_MODEL,
            available_models=[DEFAULT_CLOUD_MODEL],
            is_default=not self._model_profiles,
        ).normalized()
        self._model_profiles.append(profile)
        self._reload_settings_profiles()
        self.settings_model_profile_combo.setCurrentIndex(len(self._model_profiles) - 1)

    def _delete_model_profile(self) -> None:
        if not self._model_profiles:
            return
        index = self.settings_model_profile_combo.currentIndex()
        if not (0 <= index < len(self._model_profiles)):
            return
        deleted_default = self._model_profiles[index].is_default
        del self._model_profiles[index]
        if not self._model_profiles:
            self._ensure_model_profiles()
        if deleted_default and self._model_profiles:
            self._model_profiles[0].is_default = True
        self._reload_settings_profiles()
        self._reload_log_analysis_profiles()

    def _set_default_model_profile(self) -> None:
        index = self.settings_model_profile_combo.currentIndex()
        if not (0 <= index < len(self._model_profiles)):
            return
        self._sync_current_profile_to_state()
        for profile_index, profile in enumerate(self._model_profiles):
            profile.is_default = profile_index == index
        self._refresh_settings_model_summary()
        self._reload_log_analysis_profiles()

    def _persist_settings_config(self) -> None:
        if hasattr(self,"_nov_settings_page"):return self._nov_persist_model_metadata()
        cfg = self._settings_config()
        self.service.save_config(cfg)
        self.report_dir_input.set_path_value(str(cfg.report_output_dir))

    def _log_cloud_selection_changed(self, *_args: object) -> None:
        profile = self._selected_log_profile()
        selected_model = str(self.log_model_input.currentData() or self.log_model_input.currentText() or "")
        if profile and selected_model not in profile.available_models:
            selected_model = profile.default_model
        self._populate_model_combo(self.log_model_input, profile.available_models if profile else [], selected_model or (profile.default_model if profile else ""))
        self.log_refresh_models_button.setEnabled(profile is not None)
        status_text = self._format_profile_status(profile)
        if self._current_privacy_level() == "local-only":
            self.log_cloud_enabled_input.setChecked(False)
            self.log_cloud_enabled_input.setEnabled(False)
            self.log_cloud_status_label.setText(status_text if status_text != "未测试" else "未连接")
            self.log_cloud_status_label.setToolTip("当前安全策略为仅本地，日志分析不会发起云端模型调用。")
            return
        self.log_cloud_enabled_input.setEnabled(True)
        self.log_cloud_status_label.setToolTip("")
        self.log_cloud_status_label.setText(status_text)

    def _refresh_profile_models(self, profile: ModelConfigProfile) -> tuple[bool, str]:
        config = CloudModelConfig(
            provider=profile.provider,
            api_url=profile.api_url,
            model_name=profile.default_model,
            api_key=profile.api_key,
            timeout_seconds=profile.timeout_seconds,
        )
        result = CloudModelClient(config).list_models()
        timestamp = self._now_status_timestamp()
        if result.ok and isinstance(result.content, dict):
            models = [str(item).strip() for item in result.content.get("models", []) if str(item).strip()]
            if models:
                profile.available_models = list(dict.fromkeys(models))
                if profile.default_model not in profile.available_models:
                    profile.default_model = profile.available_models[0]
                profile.connection_status = "connected"
                profile.connection_checked_at = timestamp
                return True, ""
        profile.connection_status = "refresh_failed"
        profile.connection_checked_at = timestamp
        return False, sanitize_cloud_error(result.fallback_reason, profile.api_key)

    def _refresh_settings_profile_models(self) -> None:
        self._sync_current_profile_to_state()
        profile = self._selected_settings_profile()
        if profile is None:
            return
        ok, reason = self._refresh_profile_models(profile)
        self._load_profile_to_form(profile)
        self._refresh_settings_model_summary()
        self._reload_log_analysis_profiles()
        self._persist_settings_config()
        if reason:
            self.settings_profile_status_label.setToolTip(hide_rule_ids(reason))
        if ok:
            self.settings_profile_status_label.setText(self._format_profile_status(profile))

    def _refresh_log_profile_models(self) -> None:
        profile = self._selected_log_profile()
        if profile is None:
            return
        ok, reason = self._refresh_profile_models(profile)
        self._reload_settings_profiles()
        self._reload_log_analysis_profiles()
        self._persist_settings_config()
        if reason:
            self.log_cloud_status_label.setToolTip(hide_rule_ids(reason))
        elif ok:
            self.log_cloud_status_label.setToolTip("")

    def _save_current_config(self) -> None:
        try:
            self._persist_settings_config()
            cfg = self._settings_config()
            self._refresh_settings_model_summary()
            self._refresh_security_summary()
            self._reload_log_analysis_profiles()
            QMessageBox.information(
                self,
                "配置已保存",
                "配置已保存。登录密码不会写入本地配置文件；模型 API Key 将保存到本机配置档案中用于后续复用。",
            )
        except Exception as exc:
            QMessageBox.warning(self, "保存失败", hide_rule_ids(str(exc)))

    def _load_security_settings(self) -> None:
        if not hasattr(self, "password_min_length_input"):
            return
        policy = self.auth_service.get_password_policy()
        self.password_min_length_input.setValue(policy.min_length)
        self.password_require_digit_input.setChecked(policy.require_digit)
        self.password_require_mixed_case_input.setChecked(policy.require_mixed_case)
        self.password_require_special_input.setChecked(policy.require_special)

    def _save_password_policy(self) -> None:
        try:
            self.auth_service.update_password_policy(
                min_length=self.password_min_length_input.value(),
                require_digit=self.password_require_digit_input.isChecked(),
                require_mixed_case=self.password_require_mixed_case_input.isChecked(),
                require_special=self.password_require_special_input.isChecked(),
            )
            QMessageBox.information(self, "策略已保存", "密码复杂度设置已保存，将在后续修改密码时生效。")
        except Exception:
            QMessageBox.warning(self, "保存失败", "密码复杂度设置保存失败，请检查本地数据目录权限。")

    def _change_local_password(self) -> bool:
        ok, message = self.auth_service.change_password(
            self.current_username,
            self.current_password_input.text(),
            self.new_password_input.text(),
            self.confirm_password_input.text(),
        )
        if not ok:
            QMessageBox.warning(self, "修改失败", hide_rule_ids(message))
            return False
        self.current_password_input.clear()
        self.new_password_input.clear()
        self.confirm_password_input.clear()
        QMessageBox.information(self, "修改成功", hide_rule_ids(message))
        return True

    def show_default_password_warning_if_needed(self) -> None:
        if not self.auth_service.is_default_password_active(self.current_username):
            return
        dialog = DefaultPasswordWarningDialog(self)
        result = dialog.exec()
        if result == QDialog.Accepted and dialog.modify_now:
            self.go_to_module("settings")
            self.current_password_input.setFocus()

    def _start_inspection(self) -> None:
        if any(self.__dict__.get(name) is not None for name in ('_deep_worker', '_bp_worker')):
            return
        if self.worker is not None or self._running or self._batch_closing or self._connection_test_worker is not None:
            return
        if self._archive_refresh_pending and (self._inspection_environment_id or self._has_product_scope()):
            self.status_label.setText("环境资料正在更新，请稍候再开始巡检。")
            return
        self._nov_steps.reset()
        self._nov_progress_clock_ready = True
        if self._has_product_scope():
            self._start_product_inspection()
            return
        if hasattr(self, "product_scope_checks") and not self.product_scope_checks["vcenter"].isChecked():
            QMessageBox.warning(self, "未选择巡检范围", "请至少选择一个产品范围。")
            return
        cfg = self._current_config()
        errors = self.service.validate_config(cfg)
        if errors:
            QMessageBox.warning(self, "配置校验失败", hide_rule_ids("\n".join(errors)))
            return
        self.current_result = None
        self._last_connection_diagnostic = ''
        self.copy_diagnostic_button.setEnabled(False)
        self._standard_presentation()
        self.start_button.setEnabled(False)
        self.connection_test_button.setEnabled(False)
        self.cancel_inspection_button.setEnabled(True)
        self.cancel_inspection_button.show()
        self.open_report_button.setEnabled(False)
        self.open_word_button.setEnabled(False)
        self.open_pdf_button.setEnabled(False)
        self.open_dir_button.setEnabled(False)
        self.result_summary.clear()
        self.progress_bar.setValue(0)
        self.stage_label.setText(ui_text("准备启动"))
        self.status_label.setText(ui_text("正在初始化健康评估任务。"))
        self.result_summary.append("等待开始评估\n准备启动健康评估任务。")
        self.worker = InspectionWorker(self.service, cfg)
        self.worker.progress.connect(self._inspection_progress)
        self.worker.completed.connect(self._inspection_completed)
        self.worker.failed.connect(self._inspection_failed)
        self.worker.finished.connect(self._worker_finished)
        self._running = True
        self._inspection_progress_product='vcenter'
        self.inspection_environment_combo.setEnabled(False)
        self.worker.start()

    def _cancel_inspection(self) -> None:
        if not self.worker or not self._running:
            return
        self.cancel_inspection_button.setEnabled(False)
        self.stage_label.setText(ui_text("正在取消巡检"))
        self.status_label.setText(ui_text("已请求取消，正在等待当前可中断步骤结束。"))
        self.result_summary.append("已请求取消当前健康评估。底层采集若正在执行，将在下一个可中断点结束。")
        self.worker.request_cancel()

    @progress_view()
    def _inspection_completed(self, result: InspectionRunResult) -> None:
        from vstacklens.desktop.field_scope import worker_matches_database
        if not worker_matches_database(self):
            self.cancel_inspection_button.hide()
            self.cancel_inspection_button.setEnabled(False)
            return
        self._running = False
        self.inspection_environment_combo.setEnabled(True)
        self.current_result = result
        self.start_button.setEnabled(True)
        self.cancel_inspection_button.setEnabled(False)
        self.cancel_inspection_button.hide()
        self.connection_test_button.setEnabled(not self._batch_closing)
        available = self._available_standard_reports(result)
        self.open_report_button.setEnabled("HTML" in available)
        self.open_word_button.setEnabled("Word" in available)
        self.open_pdf_button.setEnabled("PDF" in available)
        self.open_dir_button.setEnabled(result.report_dir.is_dir())
        if result.stage == 'connection_failed':
            self._display_connection_failure(result.connection_diagnostic or {
                'message': result.error or '连接 vCenter 未成功。', 'suggested_actions': ['请查看详细运行记录。']})
            if result.html_error:
                self._last_connection_diagnostic += '\n诊断报告未能交付：' + hide_rule_ids(result.html_error)
                self.result_summary.setPlainText(self._last_connection_diagnostic)
            self.open_word_button.setEnabled(False)
            self.open_pdf_button.setEnabled(False)
            self.view_standard_report_button.setEnabled('HTML' in available)
            self._standard_presentation(result)
            self._refresh_all_data()
            self._nov_standard_completed(result, self.stage_label.text(), self.status_label.text())
            return
        missing = [name for name in ("HTML", "Word", "PDF") if name not in available]
        errors = [message for message in (result.html_error, result.docx_error, result.pdf_error,
                                          result.delivery_error, result.error) if message]
        cancelled = result.state == InspectionState.CANCELLED or result.stage == "cancelled"
        failed = result.state != InspectionState.COMPLETED or result.stage != "success" or errors or missing
        generated = "、".join(available)
        if cancelled:
            self.progress_bar.setValue(min(self.progress_bar.value(), 99))
            self.stage_label.setText(ui_text("巡检已取消"))
            status = "当前健康评估已取消，未标记为成功。"
        elif failed:
            self.progress_bar.setValue(100)
            partial = bool(available) and (missing or result.stage == "delivery_failed" or result.delivery_error)
            self.stage_label.setText(ui_text("报告部分交付失败" if partial else "健康评估失败"))
            status = (f"已保留可用报告：{generated}。" if available else "没有可交付的客户报告。")
            if missing:
                status += "不可用格式：" + "、".join(missing) + "。"

            def brief_reason(message: str) -> str:
                text = " ".join(message.split()) or "未提供详细原因"
                return text[:96] + "…" if len(text) > 96 else text

            reasons = []
            remaining_error = result.error or ""
            for name, error in (("HTML", result.html_error), ("Word", result.docx_error), ("PDF", result.pdf_error)):
                if name in missing:
                    reasons.append(f"{name}：{brief_reason(error or '报告未登记成功或文件不存在。')}")
                if error:
                    remaining_error = remaining_error.replace(error, "")
            if result.delivery_error:
                reasons.append("内部交付：" + brief_reason(result.delivery_error))
                remaining_error = remaining_error.replace(result.delivery_error, "")
            remaining_error = remaining_error.strip("；; \n")
            if remaining_error:
                reasons.append("任务：" + brief_reason(remaining_error))
            if reasons:
                status += "；".join(reasons) + "。完整原因见详细运行记录。"
        else:
            self.progress_bar.setValue(100)
            self.stage_label.setText(ui_text("健康评估完成"))
            status = f"巡检完成，已生成{generated}报告。"
        self.status_label.setText(ui_text(status))
        risk_total = actionable_risk_total(result.risk_summary)
        optimization_total = int(result.risk_summary.get("P4", 0) or 0)
        summary_lines = [
            f"任务 ID：{result.run_id}",
            f"健康状态：{self._caliber_label(result)}",
            f"风险总数：{risk_total}",
            f"优化建议：{optimization_total}",
        ]
        for name, error in (("HTML", result.html_error), ("Word", result.docx_error), ("PDF", result.pdf_error)):
            if name in available:
                summary_lines.append(f"{name} 报告：{available[name]}")
            else:
                summary_lines.append(f"{name} 不可用：{error or '报告未登记成功或文件不存在。'}")
        summary_lines.extend(dict.fromkeys(message for message in (result.delivery_error, result.error) if message))
        self.result_summary.append(hide_rule_ids("\n".join(summary_lines)))
        self._refresh_all_data()
        self.inspection_result_label.clear()
        self.view_standard_report_button.setEnabled(any((self.open_report_button.isEnabled(), self.open_word_button.isEnabled(), self.open_pdf_button.isEnabled())))
        self._standard_presentation(result)
        self._nov_standard_completed(result, self.stage_label.text(), self.status_label.text())

    @staticmethod
    def _available_standard_reports(result: InspectionRunResult) -> dict[str, Path]:
        # Rejected artifacts may be retained as quarantined evidence. Existence
        # alone must never re-enable a report that failed delivery or scanning.
        return {name: path for name, path, error in (
            ("HTML", result.report_path, result.html_error),
            ("Word", result.docx_path, result.docx_error),
            ("PDF", result.pdf_path, result.pdf_error),
        ) if not error and path is not None and path.is_file()}

    @progress_view()
    @database_view
    def _inspection_failed(self, error: str) -> None:
        message = friendly_error_message(error)
        self._running = False
        self.inspection_environment_combo.setEnabled(True)
        self.start_button.setEnabled(True)
        self.connection_test_button.setEnabled(not self._batch_closing)
        self.cancel_inspection_button.setEnabled(False)
        self.cancel_inspection_button.hide()
        self.open_report_button.setEnabled(False)
        self.open_word_button.setEnabled(False)
        self.open_pdf_button.setEnabled(False)
        self.view_standard_report_button.setEnabled(False)
        if "取消" in message:
            self.progress_bar.setValue(min(self.progress_bar.value(), 99))
            self.stage_label.setText(ui_text("巡检已取消"))
            self.status_label.setText(ui_text("当前健康评估已取消，未标记为成功。"))
        else:
            self.progress_bar.setValue(100)
            self.stage_label.setText(ui_text("健康评估失败"))
            self.status_label.setText(ui_text("请检查连接、账号或采集条件。"))
        self.result_summary.append(message)
        if "取消" not in message:
            QMessageBox.warning(self, "健康评估失败", message)
        self._refresh_all_data()
        self._nov_standard_failed(self.stage_label.text(), self.status_label.text())

    @progress_view()
    def _inspection_progress(self, progress: InspectionProgress) -> None:
        self.progress_bar.setValue(progress.percent)
        self.stage_label.setText(ui_text(progress.message))
        self.status_label.setText(ui_text(f"当前阶段：{progress.message}，进度 {progress.percent}%"))
        if progress.state in {InspectionState.CANCELLED, InspectionState.CANCELLING}:
            self.cancel_inspection_button.setEnabled(False)
        self._update_global_run_chip()
        self._append_progress_log(progress)
        self._localize_visible_text()
        if progress.error:
            self.result_summary.append(friendly_error_message(progress.error))
        self._nov_standard_progress(progress)

    def _worker_finished(self) -> None:
        if self.worker is not None:
            self.worker.deleteLater()
            self.worker = None
        self._running = False
        self._clear_product_credentials()
        self._set_product_controls_running(False)
        self.inspection_environment_combo.setEnabled(not self._batch_closing)
        self._update_global_run_chip()
        self.start_button.setEnabled(not self._batch_closing)
        self.connection_test_button.setEnabled(not self._batch_closing and self._connection_test_worker is None)
        self._nov_standard_settled()

    @progress_view('vcenter')
    def _start_connection_test(self) -> None:
        if self._connection_test_worker is not None or self._running or self._batch_closing:
            return
        self._nov_connection_input_changed()
        from vstacklens.application.connection_probe import normalize_vcenter_address
        try:
            from urllib.parse import urlparse
            address = self.vcenter_input.text().strip()
            parsed = urlparse(address if '://' in address else 'https://' + address)
            if (parsed.scheme.casefold() != 'https' or parsed.username or parsed.password
                    or parsed.query or parsed.fragment or parsed.path not in ('', '/')):
                raise ValueError('地址只能填写 IP、主机名或 HTTPS 地址，不得包含账号、密码或其他参数。')
            endpoint = normalize_vcenter_address(address)
        except ValueError as exc:
            self.stage_label.setText('无法连接 vCenter')
            self.status_label.setText(hide_rule_ids(str(exc)))
            return
        if not self.username_input.text().strip() or not self.password_input.text():
            self.stage_label.setText('无法连接 vCenter')
            self.status_label.setText('请填写 vCenter 用户名和密码后测试连接。')
            return
        self.connection_test_button.setEnabled(False)
        self.connection_test_button.setText('正在测试…')
        self.start_button.setEnabled(False)
        self.result_summary.clear()
        self._last_connection_diagnostic = ''
        self.copy_diagnostic_button.setEnabled(False)
        self.stage_label.setText('正在测试连接')
        self.status_label.setText('正在检查 vCenter 连接和登录，请稍候。')
        self.progress_bar.setRange(0, 0)
        self._connection_test_received = False
        self._connection_test_revision = self.__dict__.get("_connection_input_revision", 0)
        worker = ConnectionTestWorker(endpoint.host, endpoint.port, self.username_input.text(),
                                      self.password_input.text(), self)
        self._connection_test_worker = worker
        worker.completed.connect(self._connection_test_completed)
        worker.finished.connect(self._connection_test_finished)
        worker.start()

    @progress_view('vcenter')
    def _connection_test_completed(self, result: dict) -> None:
        if self.sender() is not self._connection_test_worker or self._batch_closing:
            return
        self._connection_test_received = True
        if self._connection_test_revision != self.__dict__.get("_connection_input_revision", 0):
            return
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(100)
        if result.get('ok'):
            self.stage_label.setText('连接测试成功')
            self.status_label.setText(hide_rule_ids(result.get('message') or '连接和登录成功。'))
            self.result_summary.append('连接和登录成功。')
            self._last_connection_diagnostic = ''
            self.copy_diagnostic_button.setEnabled(False)
        else:
            self._display_connection_failure(result.get('diagnostic') or {})
        self._nov_connection_feedback(result)

    @progress_view('vcenter')
    def _display_connection_failure(self, diagnostic: dict) -> None:
        from vstacklens.application.connection_probe import display_connection_diagnostic, format_connection_diagnostic
        diagnostic = display_connection_diagnostic(diagnostic)
        self.progress_bar.setValue(100)
        self.stage_label.setText('无法连接 vCenter')
        message = diagnostic.get('message') or '连接 vCenter 未成功。'
        actions = diagnostic.get('suggested_actions') or []
        self.status_label.setText(hide_rule_ids('\n'.join([message, *(f'建议：{action}' for action in actions)])))
        self._last_connection_diagnostic = format_connection_diagnostic(diagnostic)
        previous = self.result_summary.toPlainText()
        self.result_summary.setPlainText((previous + '\n' if previous else '') + self._last_connection_diagnostic)
        self.copy_diagnostic_button.setEnabled(True)
        # Reveal the reason when the user is still on this task; never switch
        # their page after they have moved elsewhere.
        def reveal():
            if (getattr(self, '_active_module', '') == 'inspection_center'
                    and self.inspection_pages.currentIndex() == 1
                    and self._current_connection_product()=='vcenter'):
                area = self.inspection_pages.widget(1)
                if isinstance(area, QScrollArea):
                    area.ensureWidgetVisible(self.stage_label, 0, 20)
        QTimer.singleShot(0, self, reveal)

    def _copy_connection_diagnostic(self) -> None:
        if self._last_connection_diagnostic:
            QApplication.clipboard().setText(self._last_connection_diagnostic)

    @progress_view('vcenter')
    def _connection_test_finished(self, worker=None) -> None:
        from shiboken6 import isValid
        worker = worker or self.sender()
        if worker is None or not isValid(worker):
            return
        if not worker.wait(0):
            QTimer.singleShot(10, self, lambda source=worker: self._connection_test_finished(source))
            return
        if worker is self._connection_test_worker:
            self._connection_test_worker = None
            current_inputs = self._connection_test_revision == self.__dict__.get("_connection_input_revision", 0)
            if not self._connection_test_received and current_inputs and not self._batch_closing:
                self.stage_label.setText('连接测试未完成')
                self.status_label.setText('测试未能完成，请查看运行日志后重试。')
                self.progress_bar.setRange(0, 100)
                self.progress_bar.setValue(0)
            self.connection_test_button.setText('测试连接')
            self.connection_test_button.setEnabled(not self._batch_closing and not self._running)
            self.start_button.setEnabled(not self._batch_closing and not self._running)
        worker.deleteLater()

    def _start_log_analysis(self) -> None:
        cfg = self._current_log_analysis_config()
        errors = self.service.validate_log_analysis_config(cfg)
        if errors:
            QMessageBox.warning(self, "日志分析校验失败", hide_rule_ids("\n".join(errors)))
            return
        if self.log_cloud_enabled_input.isChecked() and not cfg.cloud_assist_enabled:
            if self._current_privacy_level() == "local-only":
                self.log_result_summary.setText(ui_text("当前安全策略为仅本地，已自动切换为本地规则分析。"))
            else:
                self.log_result_summary.setText(ui_text("当前模型配置档案未配置完整或尚未保存，已自动切换为本地规则分析。"))
        self.current_log_result = None
        self.log_start_button.setEnabled(False)
        self.log_cancel_button.show()
        self.log_cancel_button.setEnabled(True)
        self._log_step_index=0;self._batch2_log_state("started","进行中")
        self.open_log_html_button.setEnabled(False)
        self.open_log_word_button.setEnabled(False)
        self.open_log_dir_button.setEnabled(False)
        self.log_result_summary.clear()
        self.log_progress_bar.setValue(0)
        self.log_stage_label.setText(ui_text("准备日志分析"))
        self.log_status_label.setText(ui_text("正在读取日志包。"))
        self.log_result_summary.setText(ui_text("0% 准备日志分析"))
        self.log_worker = LogAnalysisWorker(self.service, cfg)
        self.log_worker.progress.connect(self._log_analysis_progress)
        self.log_worker.completed.connect(self._log_analysis_completed)
        self.log_worker.failed.connect(self._log_analysis_failed)
        self.log_worker.cancelled.connect(self._log_analysis_cancelled)
        self.log_worker.finished.connect(self._log_worker_finished)
        self.log_worker.start()

    def _start_upgrade_compat(self) -> None:
        cfg = self._current_upgrade_compat_config()
        errors = self.service.validate_upgrade_compat_config(cfg)
        if errors:
            QMessageBox.warning(self, "升级兼容性校验失败", hide_rule_ids("\n".join(errors)))
            return
        self.current_upgrade_result = None
        self.upgrade_workspace.set_phase("running")
        self.upgrade_result_tree.clear()
        self.upgrade_server_summary.clear()
        self.upgrade_cancel_button.setEnabled(True)
        self.upgrade_start_button.setEnabled(False)
        self.upgrade_open_html_button.setEnabled(False)
        self.upgrade_progress_bar.setValue(0)
        self.upgrade_stage_label.setText(ui_text("准备升级兼容性检查"))
        self.upgrade_status_label.setText(ui_text("正在采集硬件与驱动信息。"))
        self.upgrade_result_summary.setText(ui_text("0% 准备升级兼容性检查"))
        self.upgrade_worker = UpgradeCompatWorker(self.service, cfg)
        self.upgrade_worker.progress.connect(self._upgrade_compat_progress)
        self.upgrade_worker.completed.connect(self._upgrade_compat_completed)
        self.upgrade_worker.failed.connect(self._upgrade_compat_failed)
        self.upgrade_worker.finished.connect(self._upgrade_worker_finished)
        self.upgrade_worker.start()

    def _cancel_upgrade_compat(self) -> None:
        if self.upgrade_worker is not None:
            self.upgrade_worker.request_cancel()
            self.upgrade_cancel_button.setEnabled(False)
            self.upgrade_status_label.setText(ui_text("已请求取消，将在当前读取步骤完成后停止。"))

    def _upgrade_compat_progress(self, progress: UpgradeCompatProgress) -> None:
        self.upgrade_workspace.set_phase("cancelled" if progress.stage=="cancelled" else "failed" if progress.stage=="failed" else "running")
        self.upgrade_progress_bar.setValue(progress.percent)
        self.upgrade_stage_label.setText("完成" if progress.stage=="success" else "已取消" if progress.stage=="cancelled" else "连接诊断" if progress.stage=="connection_diagnostic" else "进行中")
        self.upgrade_status_label.setText(ui_text(f"当前阶段：{progress.message}，进度 {progress.percent}%"))
        line = f"{progress.percent}% {progress.message}"
        if line not in self.upgrade_result_summary.toPlainText(): self.upgrade_result_summary.append(ui_text(line))
        if progress.error: self.upgrade_result_summary.setText(ui_text(friendly_error_message(progress.error)))

    def _upgrade_compat_completed(self, result: UpgradeCompatResult) -> None:
        from vstacklens.desktop.field_scope import worker_matches_database
        if not worker_matches_database(self):
            return
        self._batch2_upgrade_results(result)
        self.upgrade_workspace.set_phase("cancelled" if result.cancelled else "failed" if result.connection_diagnostic else "completed")
        self.upgrade_tree_height.queue()
        for item in self.upgrade_result_tree.findItems("",Qt.MatchContains|Qt.MatchRecursive):
            for column in range(5):item.setToolTip(column,item.text(column))
        self.upgrade_result_tree.header().setMaximumSectionSize(440)
        self.current_upgrade_result = result
        self.upgrade_start_button.setEnabled(True)
        self.upgrade_cancel_button.setEnabled(False)
        self.upgrade_open_html_button.setEnabled(bool(result.html_path and result.html_path.exists()))
        self.upgrade_progress_bar.setValue(100)
        self.upgrade_stage_label.setText("已取消" if result.cancelled else "完成" if not result.connection_diagnostic else "连接诊断完成")
        pdf_error = getattr(result, 'pdf_error', None)
        pdf_available = getattr(result, 'pdf_path', None) and result.pdf_path.is_file()
        delivery = ('HTML 已生成；PDF 未生成：' + pdf_error) if pdf_error else (
            'HTML 与 PDF 已生成。' if pdf_available else 'HTML 已生成；PDF 文件未生成。')
        notices = '；'.join(getattr(result, 'report_warnings', []))
        self.upgrade_status_label.setText(ui_text('已取消，未生成报告。' if result.cancelled else
                                                 (result.connection_diagnostic or delivery) + ('；' + notices if notices else '')))
        if result.connection_diagnostic:
            for metric_card in (self.upgrade_metric_total, self.upgrade_metric_pass, self.upgrade_metric_fail, self.upgrade_metric_unknown):
                self._set_upgrade_metric_value(metric_card, "—")
            self.upgrade_server_summary.setText("尚未建立 vCenter 连接，未执行设备和整机兼容性判定。")
        else:
            self._set_upgrade_metric_value(self.upgrade_metric_total, result.summary.get("total", 0))
            self._set_upgrade_metric_value(self.upgrade_metric_pass, result.summary.get("passed", 0))
            self._set_upgrade_metric_value(self.upgrade_metric_fail, result.summary.get("failed", 0))
            self._set_upgrade_metric_value(self.upgrade_metric_unknown, result.summary.get("unknown", 0))
            self.upgrade_server_summary.setText("\n".join(f"{item.get('model') or '资料不足'}：{item.get('status')} · {item.get('detail')}" for item in result.server_results) or "主机 SMBiosModel 资料不足。")
        self.upgrade_device_table.setRowCount(0)
        for item in result.device_results:
            row = self.upgrade_device_table.rowCount()
            self.upgrade_device_table.insertRow(row)
            matches = item.get("matches") or {}
            values = [item.get("object_name"), item.get("category"), (matches.get("vcg") or {}).get("status"), (item.get("vsan") or {}).get("status"), (matches.get("vcg") or {}).get("detail") or (item.get("vsan") or {}).get("detail") or ""]
            for column, value in enumerate(values): self.upgrade_device_table.setItem(row, column, QTableWidgetItem(ui_text(str(value or ""))))
        lines = [f"任务 ID：{result.run_id}"]
        if result.connection_diagnostic:
            lines.append(f"连接诊断：{result.connection_diagnostic}")
            lines.append("设备判定：未执行（连接未建立）")
        else:
            lines.append(f"设备：{result.summary.get('total', 0)} · 通过：{result.summary.get('passed', 0)} · 不通过：{result.summary.get('failed', 0)} · 无法确定：{result.summary.get('unknown', 0)}")
        if result.html_path: lines.append(f"HTML 报告：{result.html_path}")
        if getattr(result, 'pdf_path', None): lines.append(f'PDF 报告：{result.pdf_path}')
        if pdf_error: lines.append('PDF 未生成：' + pdf_error)
        if result.collection_warnings: lines.append(f"采集警告：{len(result.collection_warnings)} 项")
        self.upgrade_result_summary.setText(ui_text("\n".join(lines)))
        self._refresh_upgrade_hcl_status()
        self._upgrade_task_phase_changed(self.upgrade_workspace.phase)

    @database_view
    def _upgrade_compat_failed(self, error: str) -> None:
        self.upgrade_workspace.set_phase("failed")
        self.upgrade_start_button.setEnabled(True)
        self.upgrade_cancel_button.setEnabled(False)
        self.upgrade_progress_bar.setValue(100)
        self.upgrade_stage_label.setText(ui_text("升级兼容性检查失败"))
        self.upgrade_status_label.setText(ui_text("请检查 HCL 数据、采集路径和本地目录权限。"))
        self.upgrade_result_summary.setText(ui_text(friendly_error_message(error)))
        QMessageBox.warning(self, "升级兼容性检查失败", friendly_error_message(error))

    def _upgrade_worker_finished(self) -> None:
        if self.upgrade_worker is not None:
            self.upgrade_worker.deleteLater()
            self.upgrade_worker = None
        self.upgrade_cancel_button.setEnabled(False)

    def _set_upgrade_metric_value(self, card: MetricCard, value: object) -> None:
        label = next((item for item in card.findChildren(QLabel) if item.objectName() == "metricValue"), None)
        if label is not None: label.setText(str(value))
        self._batch2_metric_status(card,value)

    def _log_analysis_completed(self, result: LogAnalysisResult) -> None:
        from vstacklens.desktop.field_scope import worker_matches_database
        if not worker_matches_database(self):
            return
        self._batch2_log_state("completed","完成")
        self.current_log_result = result
        self.log_start_button.setEnabled(True)
        self.open_log_html_button.setEnabled(result.html_path.exists())
        self.open_log_word_button.setEnabled(result.docx_path.exists())
        self.open_log_dir_button.setEnabled(result.report_dir.exists())
        self.log_progress_bar.setValue(100)
        self.log_stage_label.setText(ui_text("日志分析完成"))
        engine = result.diagnosis.get("diagnosis_engine") if isinstance(result.diagnosis, dict) else {}
        model_quality = str(engine.get("model_quality") or "").strip().lower() if isinstance(engine, dict) else ""
        customer_report_mode = str(engine.get("customer_report_mode") or "rule_based").strip().lower() if isinstance(engine, dict) else "rule_based"
        fallback_reason = str(engine.get("fallback_reason") or "").strip() if isinstance(engine, dict) else ""
        api_call_attempted = bool(engine.get("api_call_attempted")) if isinstance(engine, dict) else False
        api_response_received = bool(engine.get("api_response_received")) if isinstance(engine, dict) else False
        if model_quality == "accepted" and customer_report_mode == "cloud_assisted":
            mode_line = "报告模式：云端模型辅助诊断"
            self.log_status_label.setText(ui_text("独立 HTML / Word 日志分析报告已生成。"))
        elif model_quality in {"downgraded", "rejected", "failed"}:
            mode_line = "报告模式：本地规则分析报告"
            self.log_status_label.setText(ui_text("云端辅助未达到客户报告标准，本次生成的是本地规则分析报告。"))
        elif fallback_reason:
            mode_line = "报告模式：离线日志粗排查（云端模型输出未通过质量门禁）"
            self.log_status_label.setText(ui_text("云端模型未调用成功，本次生成的是本地规则分析报告。"))
        else:
            mode_line = "报告模式：离线日志粗排查"
            self.log_status_label.setText(ui_text("独立 HTML / Word 日志粗排查报告已生成。"))
        model_used = bool(engine.get("model_used")) if isinstance(engine, dict) else False
        model_source = str(engine.get("model_source") or "rule_only") if isinstance(engine, dict) else "rule_only"
        cloud_provider = str(engine.get("cloud_provider") or "") if isinstance(engine, dict) else ""
        cloud_model = str(engine.get("model_name") or "") if isinstance(engine, dict) else ""
        cloud_target = " / ".join(part for part in (cloud_provider, cloud_model) if part) or "未指定模型"
        model_status_line = "模型调用状态：未启用云端模型，使用离线日志粗排查"
        if model_used and model_source == "cloud" and model_quality == "accepted":
            model_status_line = f"模型调用状态：云端 API 已响应并被接受（{cloud_target}）"
        elif model_used and model_source == "cloud" and model_quality == "downgraded":
            model_status_line = f"模型调用状态：云端 API 已响应，已降级为模型辅助粗排查（{cloud_target}）"
        elif api_response_received or (model_used and model_source == "cloud"):
            model_status_line = f"模型调用状态：云端 API 已响应，但模型输出未通过质量门禁（{cloud_target}）"
        elif api_call_attempted or fallback_reason:
            model_status_line = f"模型调用状态：云端 API 未调用成功（{cloud_target}）"
        stats = log_analysis_display_stats(result.summary, result.diagnosis, result.findings)
        lines = [
            f"任务 ID：{result.log_run_id}",
            mode_line,
            model_status_line,
            f"日志文件：{stats['log_files']}",
            f"关键证据：{stats['key_evidence']}",
            f"待补充材料：{stats['missing_materials']}",
            f"建议处理项：{stats['recommendations']}",
            f"HTML 报告：{result.html_path}",
            f"Word 报告：{result.docx_path}",
        ]
        if fallback_reason:
            lines.insert(3, f"模型状态说明：{fallback_reason}")
        if model_quality == "downgraded":
            lines.insert(2, "当前证据不足，不能仅凭当前 support bundle 确认最终根因。")
        elif model_quality == "rejected":
            lines.insert(2, "云端 API 已响应，但模型输出未通过质量门禁，本次生成的是日志粗排查报告。")
        elif fallback_reason:
            lines.insert(2, "云端模型未调用成功，本次生成的是日志粗排查报告。")
        self.log_result_summary.setText(ui_text("\n".join(lines)))
        self._refresh_all_data()

    def _cancel_log_analysis(self):
        worker = self.log_worker
        if worker is not None and worker.isRunning():
            worker.request_cancel()
            self.log_cancel_button.setEnabled(False)
            self.log_status_label.setText("已请求取消，等待当前步骤安全结束。")

    @database_view
    def _log_analysis_cancelled(self):
        self.current_log_result = None
        self._batch2_log_state("cancelled", "已取消")
        self.log_workspace.set_phase("cancelled")
        self.log_stage_label.setText("已取消")
        self.log_status_label.setText("日志分析已取消，未生成本次报告。")
        self.log_result_summary.setText("已取消")
        for button in (self.open_log_html_button, self.open_log_word_button, self.open_log_dir_button):
            button.setEnabled(False)
        self._refresh_all_data()

    @database_view
    def _log_analysis_failed(self, error: str) -> None:
        self._batch2_log_state("failed","失败")
        message = friendly_error_message(error)
        self.log_start_button.setEnabled(True)
        self.open_log_html_button.setEnabled(False)
        self.open_log_word_button.setEnabled(False)
        self.open_log_dir_button.setEnabled(False)
        self.log_stage_label.setText(ui_text("日志分析失败"))
        if "大模型分析失败" in message or "模型输出未通过" in message:
            self.log_status_label.setText(ui_text("大模型分析失败，未生成客户 HTML / Word 报告。"))
        else:
            self.log_status_label.setText(ui_text("请检查日志包格式、本地目录权限或稍后重试。"))
        self.log_result_summary.setText(ui_text(message))
        QMessageBox.warning(self, "日志分析失败", message)
        self._refresh_all_data()

    def _log_analysis_progress(self, progress: LogAnalysisProgress) -> None:
        state = "失败" if progress.stage=="failed" else "完成" if progress.stage=="success" else "进行中"
        self._batch2_log_state(progress.stage,state)
        if progress.stage != "failed":self.log_progress_bar.setValue(progress.percent)
        self.log_stage_label.setText(state)
        shown_percent = self.log_progress_bar.value()
        self.log_status_label.setText(ui_text(f"当前阶段：{progress.message}，进度 {shown_percent}%"))
        line = f"{progress.percent}% {progress.message}"
        if line not in self.log_result_summary.toPlainText():
            self.log_result_summary.append(ui_text(line))
        if progress.error:
            self.log_result_summary.setText(ui_text(friendly_error_message(progress.error)))

    def _log_worker_finished(self) -> None:
        self.log_start_button.setEnabled(True)
        self.log_cancel_button.hide()
        if self.log_worker is not None:
            self.log_worker.deleteLater()
            self.log_worker = None

    def _append_progress_log(self, progress: InspectionProgress) -> None:
        stage_text = progress.message.strip()
        if not stage_text:
            return
        existing = self.result_summary.toPlainText()
        line = ui_text(f"{progress.percent}% {stage_text}")
        if line not in existing:
            self.result_summary.append(line)

    def _db_path(self) -> Path:
        text = getattr(self, "db_path_input", None)
        return Path(text.path_value() if text and text.path_value() else DesktopInspectionConfig().db_path)

    def _compat_db_path(self) -> Path:
        return self.service.isolated_upgrade_compat_database_path(self._db_path())

    def _desktop_refresh_request(self) -> DesktopRefreshRequest:
        db = self._db_path().expanduser().resolve()
        compat = self._compat_db_path().expanduser().resolve()
        root = Path(self.default_report_dir_input.path_value() or self.report_dir_input.path_value()
                    or DesktopInspectionConfig().report_output_dir).expanduser().resolve()
        scope = self._workbench_request_scope(db)
        selection = self._refresh_history_selection if self._refresh_history_scope == scope else None
        baseline, comparison = selection if selection else (None, None)
        return DesktopRefreshRequest(
            db, root, compat, scope[1], scope[2], baseline, comparison,
            database_signature(db), database_signature(compat), group_key=scope[3] if len(scope) > 3 else None,
            browse_run_id=self.__dict__.get("_browse_run_id") if self.__dict__.get("_browse_scope") == scope else None,
        )

    def _refresh_all_data(self) -> None:
        if getattr(self, "_refreshing_data", False) or self._batch_closing:
            return
        from vstacklens.desktop.field_scope import reset_database_views
        reset_database_views(self)
        request = self._desktop_refresh_request()
        if self._waiting_for_group_choice(request):
            return
        if request.scope != self._data_refresh_scope:
            self._show_data_loading()
            self._data_refresh_scope = request.scope
        worker = self._data_refresh_worker
        if worker and worker.request == request and not worker.isInterruptionRequested():
            self._data_refresh_pending = None
            return
        if self._data_refresh_pending == request:
            return
        self._data_refresh_pending = request
        last = self._data_refresh_last
        if last is None or last.db_path != request.db_path or last.db_signature != request.db_signature:
            self._archive_refresh_pending = True
            # A save can change which archive row is selected. Do not allow an
            # edit/toggle on an old row while the refreshed list is pending.
            self.environment_table.setEnabled(False)
            for control in (self.environment_edit_button, self.environment_toggle_button,
                            self.environment_history_button, *self.environment_links.values()):
                control.setEnabled(False)
        if worker:
            worker.request_cancel()
        else:
            self._schedule_data_refresh()

    def _schedule_data_refresh(self) -> None:
        if self._data_refresh_scheduled or self._batch_closing:
            return
        self._data_refresh_scheduled = True
        QTimer.singleShot(0, self._start_data_refresh)

    def _start_data_refresh(self) -> None:
        self._data_refresh_scheduled = False
        if self._batch_closing or self._data_refresh_worker or not self._data_refresh_pending:
            return
        request = self._data_refresh_pending
        self._data_refresh_pending = None
        if self._report_scan_worker is not None:
            self._report_scan_pending = None
            self._report_scan_worker.request_cancel()
        import inspect

        options = {"include_preview": self._overview is None}
        if "base_result" in inspect.signature(DesktopRefreshWorker).parameters:
            options["base_result"] = self.__dict__.get("_last_desktop_display_result")
        worker = DesktopRefreshWorker(self._data_refresh_service, request, self, **options)
        self._data_refresh_worker = worker
        worker.preview_ready.connect(self._data_refresh_preview)
        worker.completed.connect(self._data_refresh_completed)
        worker.failed.connect(self._data_refresh_failed)
        worker.source_changed.connect(self._data_refresh_source_changed)
        worker.group_retired.connect(self._workbench_group_retired)
        worker.finished.connect(self._data_refresh_finished)
        worker.start()

    def _request_report_scan(self, request: DesktopRefreshRequest) -> None:
        if self._batch_closing or self._waiting_for_group_choice(request):
            return
        if self._report_scan_worker is not None:
            self._report_scan_pending = request
            self._report_scan_worker.request_cancel()
            return
        # Each worker gets its own cache dictionaries; already reconstructed
        # immutable results can be reused without sharing mutable cache state.
        service = copy(self._data_refresh_service)
        service._customer_caliber_cache = dict(self._data_refresh_service._customer_caliber_cache)
        service._customer_caliber_summary_cache = dict(self._data_refresh_service._customer_caliber_summary_cache)
        service._customer_caliber_sources = dict(self._data_refresh_service._customer_caliber_sources)
        service._fingerprint_guard = None
        worker = DesktopReportScanWorker(service, request, self)
        self._report_scan_worker = worker
        worker.completed.connect(self._report_scan_completed)
        worker.failed.connect(self._report_scan_failed)
        worker.source_changed.connect(self._report_scan_source_changed)
        worker.group_retired.connect(self._workbench_group_retired)
        worker.finished.connect(self._report_scan_finished)
        worker.start()

    def _report_scan_completed(self, request, result) -> None:
        if (self.sender() is self._report_scan_worker and not self._batch_closing
                and self._data_refresh_worker is None and self._data_refresh_pending is None
                and request == self._desktop_refresh_request()):
            rows, formats, metadata, targets, cache_writes = result
            self._desktop_report_formats.update(formats)
            self._report_metadata.update(metadata)
            self._report_targets.update(targets)
            self._populate_reports(self._merge_product_report_items(rows))
            self._queue_caliber_cache_writes(cache_writes)

    def _report_scan_failed(self, message: str) -> None:
        if self.sender() is self._report_scan_worker and not self._batch_closing:
            self.report_center_empty.setText(message)

    def _report_scan_source_changed(self, request) -> None:
        if self.sender() is self._report_scan_worker and not self._batch_closing:
            self._report_scan_pending = self._desktop_refresh_request()

    def _report_scan_finished(self, worker=None) -> None:
        from shiboken6 import isValid
        worker = worker or self.sender()
        if worker is None or not isValid(worker):
            return
        if not worker.wait(0):
            QTimer.singleShot(10, self, lambda source=worker: self._report_scan_finished(source))
            return
        if worker is self._report_scan_worker:
            self._report_scan_worker = None
            request = self._report_scan_pending
            self._report_scan_pending = None
            if (request is not None and not self._batch_closing and self._data_refresh_worker is None
                    and request == self._desktop_refresh_request()):
                self._request_report_scan(request)
        worker.deleteLater()

    def _data_refresh_preview(self, request: DesktopRefreshRequest, dashboard: DashboardData, preview_data) -> None:
        worker = self.sender()
        if (worker is not self._data_refresh_worker or self._batch_closing
                or self._data_refresh_pending or request != self._desktop_refresh_request()):
            return
        if (self._data_refresh_last is not None and self._overview is not None
                and self._data_refresh_last.scope == request.scope):
            return  # Keep the complete current view until the new snapshot is ready.
        try:
            self._task_numbers, self._desktop_report_formats = preview_data
            self._populate_dashboard(dashboard)
            if getattr(self, '_active_module', '') == 'dashboard':
                self._update_current_object_bar()
                # The preview can arrive while the first native frame is still
                # being painted; schedule a complete navigation repaint too.
                self.nav.viewport().update()
                self.update()
            self._legacy_home_preview = bool(dashboard.has_data)
            if self._legacy_home_preview and self._legacy_dashboard_page is not None:
                self._mark_legacy_trend_pending()
        except Exception:  # The full refresh may still succeed independently.
            LOGGER.exception('Desktop dashboard preview could not be displayed')
            self._overview = None
            self._show_data_error()

    def _data_refresh_completed(self, result: DesktopRefreshResult) -> None:
        worker = self.sender()
        if worker is not self._data_refresh_worker or self._batch_closing:
            return
        current = self._desktop_refresh_request()
        if self._data_refresh_pending or result.request != current:
            if current.scope != self._data_refresh_scope:
                self._show_data_loading()
                self._data_refresh_scope = current.scope
            self._data_refresh_pending = current
            return
        self._refreshing_data = True
        try:
            if result.browse_rejected or result.request.browse_run_id is None:
                self._browse_run_id = None
                self._browse_scope = None
            if result.browse_rejected:
                from dataclasses import replace

                result = replace(result, request=replace(result.request, browse_run_id=None))
            result = self._adopt_result_group(result)
            self._refresh_all_data_impl(result)
            self._data_refresh_last = result.request
            self._queue_caliber_cache_writes(result.cache_writes)
        except Exception:  # noqa: BLE001 - do not replace a failed load with a healthy view.
            LOGGER.exception("Desktop local data could not be displayed")
            self._show_data_error()
        finally:
            self._refreshing_data = False

    def _data_refresh_failed(self, message: str) -> None:
        if self.sender() is not self._data_refresh_worker or self._data_refresh_pending or self._batch_closing:
            return
        if self.__dict__.get("_browse_pending") and self.__dict__.get("_browse_run_id"):
            self._return_to_latest()
            self.risk_empty.setText("历史记录读取失败，正在返回最新")
            self.asset_empty.setText(self.risk_empty.text())
            return
        self._show_data_error(message)

    def _data_refresh_source_changed(self, request) -> None:
        if self.sender() is self._data_refresh_worker and not self._batch_closing:
            self._data_refresh_pending = self._desktop_refresh_request()

    def _data_refresh_finished(self, worker=None) -> None:
        from shiboken6 import isValid
        worker = worker or self.sender()
        if worker is None or not isValid(worker):
            return
        if not worker.wait(0):
            QTimer.singleShot(10, self, lambda source=worker: self._data_refresh_finished(source))
            return
        if worker is not self._data_refresh_worker:
            return
        self._data_refresh_worker = None
        worker.deleteLater()
        if self._batch_closing:
            self._finish_safe_close()
        elif self._data_refresh_pending:
            self._schedule_data_refresh()

    def _queue_caliber_cache_writes(self, writes) -> None:
        if self._batch_closing:
            return
        for entry in writes:
            db, run_id, version, fingerprint = entry[:4]
            self._caliber_write_pending[(str(db), run_id, version, fingerprint)] = entry
        if self._caliber_write_pending and self._caliber_write_worker is None:
            QTimer.singleShot(0, self._start_caliber_cache_writer)

    def _start_caliber_cache_writer(self) -> None:
        if self._batch_closing or self._caliber_write_worker is not None or not self._caliber_write_pending:
            return
        writes = list(self._caliber_write_pending.values())
        self._caliber_write_pending.clear()
        worker = DesktopCaliberCacheWorker(writes, self)
        self._caliber_write_worker = worker
        worker.finished.connect(self._caliber_cache_writer_finished)
        worker.start()

    def _caliber_cache_writer_finished(self, worker=None) -> None:
        from shiboken6 import isValid
        worker = worker or self.sender()
        if worker is None or not isValid(worker):
            return
        if not worker.wait(0):
            QTimer.singleShot(10, self, lambda source=worker: self._caliber_cache_writer_finished(source))
            return
        if worker is not self._caliber_write_worker:
            return
        self._caliber_write_worker = None
        worker.deleteLater()
        if self._batch_closing:
            self._caliber_write_pending.clear()
            self._finish_safe_close()
        elif self._caliber_write_pending:
            QTimer.singleShot(0, self._start_caliber_cache_writer)

    def _shutdown_data_refresh(self) -> None:
        self._data_refresh_pending = None
        self._caliber_write_pending.clear()
        worker = self._data_refresh_worker
        if worker is not None:
            if worker.isRunning():
                worker.request_cancel()
            worker.wait()
        if self._upgrade_status_worker is not None:
            self._upgrade_status_worker.wait()
        if self._report_scan_worker is not None:
            self._report_scan_worker.request_cancel()
            self._report_scan_worker.wait()
        if self._connection_test_worker is not None:
            self._connection_test_worker.request_cancel()
            self._connection_test_worker.wait()
        if self._caliber_write_worker is not None:
            self._caliber_write_worker.request_cancel()
            self._caliber_write_worker.wait()

    def _active_workers(self):
        workers = super()._active_workers()
        workers.extend(w for w in self.__dict__.get('_nov_read_workers',[]) if w not in workers)
        for name in ('_deep_worker', '_bp_worker'):
            inspection = self.__dict__.get(name)
            if inspection is not None and inspection not in workers:
                workers.append(inspection)
        export = self.__dict__.get('_history_export_worker')
        if export is not None and export not in workers:workers.append(export)
        manual = self.__dict__.get('_nov_manual_worker')
        if manual is not None and manual not in workers:workers.append(manual)
        # Keep the native worker owned until its queued finished callback runs.
        worker = self._data_refresh_worker
        if worker is not None and worker not in workers:
            workers.append(worker)
        worker = self._upgrade_status_worker
        if worker is not None and worker not in workers:
            workers.append(worker)
        worker = self._report_scan_worker
        if worker is not None and worker not in workers:
            workers.append(worker)
        worker = self._connection_test_worker
        if worker is not None and worker not in workers:
            workers.append(worker)
        worker = self._caliber_write_worker
        if worker is not None and worker not in workers:
            workers.append(worker)
        operations = self.__dict__.get("operations_page")
        if operations is not None:
            workers.extend(operations.active_workers())
        return workers

    def _show_data_loading(self) -> None:
        request = self._desktop_refresh_request()
        previous = self.__dict__.get("_last_desktop_display_result")
        self._historical_view = None
        self._browse_pending = bool(request.browse_run_id)
        if previous and previous.request.environment_scope == request.environment_scope:
            if previous.request.browse_run_id != request.browse_run_id:
                self._browse_pending = True
                self._nov_asset_selected = None
                self.risk_splitter.hide()
                self.asset_splitter.hide()
                self.risk_empty.setText("正在加载")
                self.asset_empty.setText("正在加载")
                self.risk_empty.show()
                self.asset_empty.show()
                self._sync_history_banners()
                return
        self._sync_history_banners()
        self._restore_home_cache()
        self._home_data = {}
        self._nov_history_rows = []
        self._v5_recent_rows = []
        self._v5_recent.refresh([], {})
        self._v5_sync_workspace()

        self._nov_asset_selected = None
        self._nov_tasks.setRowCount(0)
        self._nov_history_export.setEnabled(False)
        self._nov_history_stack.hide()
        self._nov_history_message.setText("正在加载")
        self._nov_history_message.show()
        # Clear the previous scope before it can be mistaken for the new one.
        self._overview = None
        self._archive_history_cache = {}
        self._asset_records = []
        self._desktop_report_formats = {}
        self._report_metadata = {}
        self._report_targets = {}
        self._environment_has_runs = False
        self._product_data = {'loading': True, 'ready': False, 'targets': [], 'rows': [], 'runs': {}, 'target_runs': {}}
        self._task_numbers = {}
        self._scope_overview = None
        self._caliber_run_id = None
        self._all_risk_items = []
        self._risk_items = []
        self._asset_items = []
        self._check_evidence_items = []
        self._history_comparison = None
        self._sync_history_report_actions()
        if self._legacy_dashboard_page is not None:
            self._legacy_home_loading_label.setText("正在加载本地巡检记录…")
            self.dashboard_stack.setCurrentIndex(2)
        if not getattr(self, "_product_targets", []):
            # Before target identities load, do not let an unbound product
            # credential draft be overwritten by the first target selection.
            for index in (1, 2):
                self.product_connection_tabs.widget(index).setEnabled(False)
        self._populate_risk_table()
        self.risk_empty.setText("正在加载当前环境的风险记录…")
        self._populate_asset_table()
        self.asset_empty.setText("正在加载当前环境的资产记录…")
        for button in self.asset_category_buttons.values():
            button.setText(button.text().rsplit(" ", 1)[0] + " —")
        self.asset_detail_dialog.hide()
        if self._legacy_dashboard_page is not None:
            self._populate_check_evidence()
            self.dashboard_certificate_summary.setText("正在加载证书和授权核验记录…")
        self._report_items = []
        blocked = self.report_list.blockSignals(True)
        self.report_list.setRowCount(0)
        self.report_list.blockSignals(blocked)
        self.report_splitter.hide()
        self.report_delivery.hide()
        for control in (self.open_selected_report_button, self.open_selected_dir_button,
                        self.report_copy_path_button, self.report_word_button,
                        self.report_pdf_button, self.delete_report_button):
            control.setEnabled(False)
        self.report_center_empty.setText("正在加载报告记录…")
        self.report_center_empty.show()
        self.report_empty_action.hide()
        if hasattr(self, "product_result_table"):
            blocked = self.product_result_table.blockSignals(True)
            self.product_result_table.setRowCount(0)
            self.product_result_table.blockSignals(blocked)
            self._product_result_checks = []
            self._product_result_displayed_run_id = None
            self.product_result_detail.clear()
            self.product_result_summary.setText("正在加载当前范围的产品结果…")
        self.history_content.hide()
        self.history_empty.show()
        self.history_empty_text.setText("正在加载历史对比…")
        self.history_compare_button.setEnabled(False)
        for combo in (self.baseline_run_combo, self.comparison_run_combo):
            blocked = combo.blockSignals(True)
            combo.clear()
            combo.blockSignals(blocked)
        self._populate_desktop_tasks(self.inspection_tasks_table, [])
        self.inspection_latest_task.setText("正在加载巡检记录…")
        self.inspection_latest_state.setText("加载中")
        self.current_object_label.setText("正在加载当前环境的本地数据…")

    def _show_data_error(self, message: str = "本地数据加载失败，请稍后重试。") -> None:
        self.home_page.show_error(message)
        self._nov_history_message.setText(message)
        self._nov_history_message.show()
        self._data_refresh_last = None
        self._asset_records = []
        self._desktop_report_formats = {}
        self._report_metadata = {}
        self._report_targets = {}
        self._environment_has_runs = False
        self._product_data = {'ready': False, 'targets': [], 'rows': [], 'runs': {}, 'target_runs': {}}
        self._overview = None
        self._scope_overview = None
        self._caliber_run_id = None
        self._all_risk_items = []
        self._risk_items = []
        self._asset_items = []
        self._report_items = []
        if self._legacy_dashboard_page is not None:
            self._legacy_home_loading_label.setText(message)
            self.dashboard_stack.setCurrentIndex(2)
        self.risk_splitter.hide()
        self.risk_empty.setText(message)
        self.risk_empty.show()
        self.asset_splitter.hide()
        self.asset_empty.setText(message)
        self.asset_empty.show()
        self.report_splitter.hide()
        self.report_delivery.hide()
        for control in (self.open_selected_report_button, self.open_selected_dir_button,
                        self.report_copy_path_button, self.report_word_button,
                        self.report_pdf_button, self.delete_report_button):
            control.setEnabled(False)
        self.report_center_empty.setText(message)
        self.report_center_empty.show()
        self.history_content.hide()
        self.history_empty_text.setText(message)
        self.history_empty.show()
        self.current_object_label.setText(message)
        self.environment_table.setEnabled(False)
        for control in (self.environment_edit_button, self.environment_toggle_button,
                        self.environment_history_button, *self.environment_links.values()):
            control.setEnabled(False)

    def _refresh_all_data_impl(self, result: DesktopRefreshResult) -> None:
        from dataclasses import fields, replace
        previous = getattr(self, '_last_desktop_display_result', None)
        self._browse_pending = False
        if previous is not None and result.home_view is previous.home_view and result.dashboard is previous.dashboard:
            self._bind_result_view(result)
            self._last_desktop_display_result = replace(result, cache_writes=[])
            return
        if (previous is not None and self._overview is not None and previous.request.scope == result.request.scope
                and previous.request.baseline_run_id == result.request.baseline_run_id
                and previous.request.comparison_run_id == result.request.comparison_run_id
                and all(getattr(previous,field.name)==getattr(result,field.name)
                        for field in fields(result) if field.name not in {'request','cache_writes'})):
            self.environment_table.setEnabled(True)
            self._environment_selected()
            self._archive_refresh_pending = False
            self._last_desktop_display_result = replace(result, cache_writes=[])
            return
        self._desktop_report_formats = result.report_formats
        self._report_metadata = result.report_metadata
        self._report_targets = result.report_targets
        self._environment_has_runs = result.environment_has_runs
        self._product_data = result.products
        self._sync_current_product_delivery_buttons()
        self._task_numbers = result.task_numbers
        if not self._close_choice_edited:
            self.close_choice_combo.setCurrentIndex(self.close_choice_combo.findData(result.close_choice))
        if result.close_choice_error:
            self.status_label.setText("关闭设置读取失败，本次仍需明确选择；不会自动隐藏窗口。")
        self._home_data = result.home_view
        self._nov_archive_versions = {k:v.get("version") for k,v in result.home_view.get("archive_metadata",{}).items()}
        self._nov_customers = result.home_view.get("customers",[])
        dashboard = result.scoped_dashboard
        self._populate_dashboard(dashboard)
        self._scope_overview = result.scoped_dashboard
        history_rows = result.history_rows
        self._populate_desktop_tasks(self.inspection_tasks_table, history_rows)
        latest = history_rows[0] if history_rows else None
        latest_text = "尚无巡检记录"
        if latest:
            latest_text = f"{self._short_task(latest.run_id)} · {local_time(latest.finished_at or latest.updated_at)}"
        self.inspection_latest_task.setText(latest_text)
        self.inspection_latest_task.setToolTip(latest.run_id if latest else "")
        latest_status = ui_text(latest.run_status) if latest else "等待开始"
        if latest and getattr(latest, "connection_failed", False):
            latest_status = "连接失败"
        self.inspection_latest_state.setText(latest_status)
        self.inspection_latest_state.setProperty("status", latest.run_status if latest else "unknown")
        self.report_center_empty.setText("尚无实际生成的报告")
        self._populate_reports(self._merge_product_report_items(result.report_items))
        self._check_evidence_items = result.evidence_items
        self._bind_result_view(result)
        if self._legacy_dashboard_page is not None:
            self._populate_check_evidence()
        self.environment_table.setEnabled(True)
        self._populate_vcenter_center(result.archives, result.archive_histories)
        self._modern_environment_table()
        if getattr(self, '_field_bank_rebind', False):
            self._nov_populate_batch_targets()
            self._nov_new_plan()
            self._field_bank_rebind = False
        if 'upgrade_compat' in getattr(self, '_loaded_modules', set()) or hasattr(self, 'upgrade_vcenter_input'):
            from vstacklens.desktop.field_scope import sync_upgrade_customer
            sync_upgrade_customer(self)
        self._populate_product_targets()
        for index in (1, 2):
            self.product_connection_tabs.widget(index).setEnabled(True)
        # The new history tabs share the selectors, while rendering their own saved projection.
        self._history_comparison = result.history_comparison
        self._populate_history_options(result.history_comparison)
        self._update_current_object_bar()
        self._localize_visible_text()
        self._archive_refresh_pending = False
        self._last_desktop_display_result = replace(result, cache_writes=[])
        self._workbench_data_ready(result)

    def _bind_result_view(self, result):
        self._customer_risk_view = getattr(result, "customer_risk_view", {})
        self._historical_view = result.historical_view
        source = result.historical_view or result
        self._caliber_run_id = source.run_id if result.historical_view else result.scoped_dashboard.run_id
        self._asset_records = source.asset_records
        self._asset_items = source.asset_items
        self._all_risk_items = source.risk_items
        self._risk_items = [
            item for item in source.risk_items if self.risk_non_reported.isChecked() or not item.non_report_reason
        ]
        self._sync_history_banners()
        self._populate_risk_table()
        self._populate_asset_table()

    def _update_current_object_bar(self):
        from html import escape
        data = getattr(self, "_overview", None)
        product_text = self._product_context_text() if hasattr(self, "_product_context_text") else None
        if product_text and getattr(self, "_active_module", "") not in {"log_analysis", "vcenter_management"}:
            text = escape(product_text)
        elif getattr(self, "_active_module", "") == "log_analysis": text = "本次无需连接 vCenter"
        elif getattr(self, "_active_module", "") == "vcenter_management": text = "环境档案 · 本机登记的客户环境（实时连接未检测）"
        elif getattr(self, "_active_module", "") == "inspection_center":
            target = next((e for e in self._environment_archives if e.environment_id == self._inspection_environment_id), None)
            index = self.inspection_pages.currentIndex()
            text = "计划标准巡检 · 各计划使用独立目标与会话授权" if index == 3 else "批量标准巡检 · 各项独立环境和报告，不切换单环境结果范围" if index == 2 else escape(f"本次巡检目标：{target.customer_name} / {target.name} · {target.address}" if target else "标准巡检 · 手动输入目标（结果以对应任务为准）")
            if index == 4:
                text = "产品结果 · 已保存证据、来源与验证层级"
            elif index == 1 and self._has_product_scope():
                text = "综合巡检（实验） · 显式选择产品目标，按目标独立认证"
        elif self._environment_id:
            env = next((e for e in self._environment_archives if e.environment_id == self._environment_id), None)
            text = escape(f"限定环境：{env.customer_name} / {env.name} · {env.address}" if env else "所选环境不存在，请取消环境限定")
        elif data is None:
            text = "正在加载当前环境的本地数据…" if self._data_refresh_last is None else "尚无巡检记录"
        elif not data.has_data: text = "尚无巡检记录"
        else:
            label_style = f'color:{COLORS["subtext"]};font-size:{TYPOGRAPHY["secondary"]}px;'
            value_style = f'font-size:{TYPOGRAPHY["context_value"]}px;font-weight:700;'
            text = (f'<span style="{label_style}">客户：</span><span style="{value_style}">{escape(data.customer_name)}</span>'
                    f'　　<span style="{label_style}">vCenter：</span><span style="{value_style}">{escape(data.vcenter)}</span>'
                    f'　<span style="{label_style}">（最近一次巡检）</span>')
        self.current_object_label.setText(text)
        self.current_object_label.setToolTip(self.current_object_label.text())
        self.clear_environment_button.setVisible(bool(self._environment_id or getattr(self, "_product_scope_target_id", None)))

    def _populate_dashboard(self, data: DashboardData) -> None:
        self._overview = data
        self._legacy_home_preview = False
        if self._legacy_dashboard_page is not None:
            Layout3aMixin._populate_dashboard(self, data)

    @staticmethod
    def _dashboard_health_reason(status: str, health_impact: dict[str, int]) -> str:
        if status == "危险":
            return f"发现 {int(health_impact.get('critical', 0) or 0)} 项影响环境可用性的严重问题"
        if status == "关注":
            return "存在需要安排处理的健康关注项"
        if status == "存在整改事项":
            return "存在一般维护问题，当前未发现严重健康影响"
        if ui_text(status) == "早期巡检":
            return "上次巡检在口径更新前，需重新巡检后给出结论"
        if status == "评估受限":
            return "关键检查覆盖受限，当前结论仅基于已确认数据"
        return "本次必要检查未发现需处理的运行风险"

    def _populate_reports(self, rows: list[ReportCenterItem]) -> None:
        from datetime import timezone

        def timestamp(item):
            try:
                stamp = datetime.fromisoformat(item.assessment_time)
            except (TypeError, ValueError):
                return float("-inf")
            if stamp.tzinfo is None:
                stamp = stamp.replace(tzinfo=timezone.utc)
            return stamp.timestamp()

        Layout3a2Mixin._populate_reports(self, sorted(rows, key=timestamp, reverse=True))
        if self._environment_id and not rows:
            self.report_center_empty.setText("该环境尚无巡检记录，完成巡检后可查看报告。" if not self._environment_has_runs else "该环境没有可用报告：生成未成功或文件缺失。历史巡检记录仍保留。")
        else:
            self.report_center_empty.setText("尚无实际生成的报告")

    def _populate_report_list(self, rows=None) -> None:
        if hasattr(self,"_nov_report_page"):return self._modern_report_populate(rows)
        return Layout3a2Mixin._populate_report_list(self ,rows)

    def _populate_history_table(self, table: QTableWidget, rows: list[ReportHistoryItem]) -> None:
        table.setRowCount(len(rows))
        for index, item in enumerate(rows):
            risk_total = actionable_risk_total(item.risk_summary)
            values = [
                item.generated_at or item.updated_at or "",
                item.customer_name,
                item.vcenter,
                item.run_status,
                ui_text(item.health_status),
                str(risk_total),
            ]
            if table.columnCount() > 6:
                values.append(str(item.report_path or ""))
            for column, value in enumerate(values):
                cell = QTableWidgetItem(ui_text(value))
                cell.setData(Qt.UserRole, str(item.report_path or ""))
                table.setItem(index, column, cell)
        table.resizeColumnsToContents()
        if table.columnCount() > 6:
            table.horizontalHeader().setSectionResizeMode(6, QHeaderView.Stretch)
        elif table.columnCount() > 2:
            table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)

    def _populate_risk_table(self) -> None:
        if hasattr(self,"_nov_risk_page"):return self._modern_risk_populate()
        return Layout3aMixin._populate_risk_table(self)

    def _risk_selection_changed(self, *_args) -> None:
        if hasattr(self,"_nov_risk_page"):return self._modern_risk_selected()
        return Layout3aMixin._risk_selection_changed(self)

    def _engineer_risk_detail(self, item: PlatformFindingItem) -> None:
        affected = "、".join(item.affected_components) if item.affected_components else "无"
        source = self._business_source_label(item.object_type, item.source_path)
        self.risk_detail.setPlainText(
            ui_text("\n".join(
                [
                    f"风险名称：{item.title}",
                    f"风险等级：{item.risk_level}",
                    f"客户报告：{item.non_report_reason or '纳入'}",
                    f"影响对象：{item.object_name}",
                    "",
                    f"当前观察值：{item.current_observed or '未记录'}",
                    f"建议基线：{item.expected_state or '按健康评估基线执行'}",
                    f"数据来源：{source}",
                    f"发现时间：{item.collected_at or item.last_seen_at or '未记录'}",
                    "",
                    f"影响说明：{item.impact or '未记录'}",
                    f"整改建议：{item.remediation or '未记录'}",
                    f"参考说明：{item.explanation or item.evidence_summary or '已根据采集到的环境状态完成判断。'}",
                    f"受影响组件：{affected}",
                ]
            ))
        )

    def _format_raw_evidence(self, raw: dict[str, Any]) -> str:
        if not raw:
            return "当前未提供结构化依据"
        try:
            return json.dumps(self._safe_evidence_value(raw), ensure_ascii=False, indent=2)
        except TypeError:
            return str(raw)

    def _safe_evidence_value(self, value: Any) -> Any:
        if isinstance(value, bool):
            return "是" if value else "否"
        if isinstance(value, list):
            return [self._safe_evidence_value(item) for item in value]
        if isinstance(value, dict):
            blocked = {
                "implementation_status",
                "execution_mode",
                "capability_required",
                "collector_version",
                "confidence_reason",
                "raw_ref",
            }
            return {str(key): self._safe_evidence_value(item) for key, item in value.items() if str(key) not in blocked}
        return value

    def _risk_status_text(self, status: str) -> str:
        return {
            "open": "待整改",
            "resolved": "已解决",
            "exception": "已例外",
            "reopened": "重新出现",
        }.get(status, "待跟进")

    def _desktop_certificate_details(self):
        from vstacklens.reports.certificate_details import certificate_details
        assets={}
        for asset in self._asset_records:
            assets.setdefault(asset['object_type'],[]).append(asset)
        return certificate_details(self._check_evidence_items,assets=assets,
            collected_at=getattr(self._scope_overview,'finished_at',''))

    def _desktop_license_details(self):
        from vstacklens.reports.license_evidence import license_details
        assets={}
        for asset in self._asset_records:
            assets.setdefault(asset['object_type'],[]).append(asset)
        rows=license_details(self._check_evidence_items,assets=assets,
            collected_at=getattr(self._scope_overview,'finished_at',''))
        identities={(item.object_type,item.object_key or item.object_name) for item in self._check_evidence_items
                    if item.rule_id in {'VSL-VC-006','VSL-HOST-023'}}
        return [row for row in rows if (row['object_type'],row['object_key'] or row['name']) in identities]

    def _populate_check_evidence(self) -> None:
        if not hasattr(self, "dashboard_certificate_summary"):
            return
        if not self._check_evidence_items:
            self._certificate_detail_rows=[]
            self.dashboard_certificate_summary.setText("本次评估未形成证书或授权核验记录；该区域保持评估受限，不按正常处理。")
            self.dashboard_certificate_list.clear()
            self.dashboard_certificate_list.hide()
            self.dashboard_certificate_detail.setText(ui_text("暂无核验明细。"))
            self.dashboard_certificate_detail.hide()
            self.dashboard_certificate_toggle.setEnabled(False)
            self.dashboard_certificate_toggle.setText("查看核验明细")
            return
        counts = {"success": 0, "warning": 0, "danger": 0, "unknown": 0}
        details: list[str] = []
        license_items = self._desktop_license_details()
        license_by_key = {(row['object_type'],row['object_key']):row for row in license_items}
        ordered_items = sorted(
            self._check_evidence_items,
            key=lambda item: {"danger": 0, "warning": 1, "success": 2}.get(self._check_status_key(item.result_status), 3),
        )
        for item in self._check_evidence_items:
            key = self._check_status_key(item.result_status)
            if item.rule_id in {'VSL-VC-006','VSL-HOST-023'}:
                row = license_by_key.get((item.object_type,item.object_key)) or {}
                key = {'正常':'success','即将过期':'warning','已过期':'danger'}.get(row.get('status'),'unknown')
            if key == 'unknown':
                counts['unknown'] += 1
                continue
            if key == "success":
                counts["success"] += 1
            elif key == "danger":
                counts["danger"] += 1
            else:
                counts["warning"] += 1
            if item.rule_id in {'VSL-VC-005','VSL-HOST-008','VSL-VC-006','VSL-HOST-023'}:
                continue
            details.append(
                "\n".join(
                    [
                        f"{self._check_category_label(item)} · {self._check_status_text(item.result_status)}",
                        f"对象：{item.object_type} · {item.object_name}",
                        f"当前状态：{item.current_observed or '未记录'}",
                        f"来源：{self._business_source_label(item.object_type, item.source_path, item.rule_id)} · 采集时间：{item.collected_at or '未记录'}",
                    ]
                )
            )
        self.dashboard_certificate_summary.setText(
            f"已核验 {len(self._check_evidence_items)} 项：{counts['success']} 项正常，{counts['warning']} 项需关注，{counts['danger']} 项异常"
            + (f"，{counts['unknown']} 项资料不足" if counts['unknown'] else '') + '。'
        )
        certificate_items = self._desktop_certificate_details()
        display_items = [{**row,'days_text':f"{row['days']:g} 天" if row['days'] is not None else '资料不足'} for row in certificate_items]
        display_items += [{**row,'days_text':row['days']} for row in license_items]
        for row in display_items:
            days=row['days_text']
            details.append(f"对象：{row['name']}\n到期日期：{row['expiry_date'] or '资料不足'}\n剩余天数：{days}\n状态：{row['status']}")
        self.dashboard_certificate_list.clear()
        self._certificate_detail_rows = display_items[:min(6,len(certificate_items))]
        for item in self._certificate_detail_rows:
            days=item['days_text']
            label = f"{item['name']} · {item['status']}\n到期 {item['expiry_date'] or '资料不足'} · 剩余 {days}"
            entry = QListWidgetItem(ui_text(label))
            entry.setToolTip(ui_text(label))
            entry.setForeground(QColor(COLORS['subtext'] if item['status']=='资料不足' else COLORS.get(item['risk_level'],COLORS['text'])))
            entry.setSizeHint(QSize(280, 52))
            self.dashboard_certificate_list.addItem(entry)
        self.dashboard_certificate_list.setVisible(self.dashboard_certificate_list.count() > 0)
        self.dashboard_certificate_detail.setText(ui_text("\n\n".join(details)))
        self.dashboard_certificate_toggle.setEnabled(True)

    def _check_evidence_selection_changed(self, *_args) -> None:
        row = self.check_evidence_list.currentRow()
        if row < 0 or row >= len(self._check_evidence_items):
            return
        self._show_check_evidence_detail(self._check_evidence_items[row])

    def _show_check_evidence_detail(self, item: CheckEvidenceItem) -> None:
        if item.rule_id in {'VSL-VC-006','VSL-HOST-023'}:
            candidates=[row for row in self._desktop_license_details()
                        if row['object_type']==item.object_type and ((item.object_key and row['object_key']==item.object_key)
                        or (not item.object_key and row['name']==item.object_name))]
            row=candidates[0] if len(candidates)==1 else {'name':item.object_name,'expiry_date':'资料不足','days':'资料不足','status':'资料不足'}
            self.check_evidence_detail.setText(ui_text(f"对象：{row['name']}\n到期日期：{row['expiry_date']}\n剩余天数：{row['days']}\n状态：{row['status']}"))
            return
        if item.rule_id in {'VSL-VC-005','VSL-HOST-008'}:
            candidates=[row for row in self._desktop_certificate_details()
                        if (item.object_key and row['object_key']==item.object_key)
                        or (not item.object_key and row['name']==item.object_name)]
            if len(candidates)!=1:
                self.check_evidence_detail.setText('资料不足')
                return
            row=candidates[0]
            days=f"{row['days']:g} 天" if row['days'] is not None else '资料不足'
            self.check_evidence_detail.setText(ui_text(f"对象：{row['name']}\n到期日期：{row['expiry_date'] or '资料不足'}\n剩余天数：{days}\n状态：{row['status']}"))
            return
        source = self._business_source_label(item.object_type, item.source_path, item.rule_id)
        self.check_evidence_detail.setText(
            ui_text("\n".join(
                [
                    f"核验类别：{self._check_category_label(item)}",
                    f"状态：{self._check_status_text(item.result_status)}",
                    f"对象类型：{item.object_type}",
                    f"对象名称：{item.object_name}",
                    "",
                    f"当前状态：{item.current_observed or '未记录'}",
                    f"建议状态：{item.expected_state or '按健康评估基线执行'}",
                    f"数据来源：{source}",
                    f"采集时间：{item.collected_at or '未记录'}",
                    f"说明：{item.explanation or item.evidence_summary or '已根据采集到的环境状态完成核验。'}",
                ]
            ))
        )

    def _check_category_label(self, item: CheckEvidenceItem) -> str:
        if item.rule_id in {"VSL-VC-005"}:
            return "vCenter 证书状态"
        if item.rule_id in {"VSL-VC-006"}:
            return "vCenter 授权状态"
        if item.rule_id in {"VSL-HOST-008"}:
            return "ESXi 证书状态"
        if item.rule_id in {"VSL-HOST-023"}:
            return "ESXi 主机授权状态"
        return "环境核验结果"

    def _business_source_label(self, object_type: str, source_path: str = "", rule_id: str = "") -> str:
        text = f"{object_type} {source_path} {rule_id}".lower()
        if "licenseassignmentmanager" in text:
            return "vCenter 授权信息"
        if "host product information" in text:
            return "ESXi 主机产品授权信息"
        if "host" in text and ("license" in text or "023" in text):
            return "ESXi 主机授权状态"
        if "host" in text and ("certificate" in text or "008" in text):
            return "ESXi 证书信息"
        if "license" in text or "006" in text:
            return "vCenter 授权状态"
        if "certificate" in text or "005" in text:
            return "vCenter 证书信息"
        if object_type == "Datastore":
            return "数据存储运行状态"
        if object_type == "HostSystem":
            return "ESXi 主机运行状态"
        if object_type == "VirtualMachine":
            return "虚拟机运行状态"
        if object_type == "ClusterComputeResource":
            return "集群配置状态"
        if object_type == "vCenter":
            return "vCenter 管理平台"
        return "环境采集数据"

    def _check_status_key(self, status: str) -> str:
        return {
            "passed": "success",
            "failed": "danger",
            "unavailable": "warning",
            "error": "danger",
            "not_applicable": "planned",
        }.get(status, "planned")

    def _check_status_text(self, status: str) -> str:
        return {
            "passed": "通过",
            "failed": "风险命中",
            "unavailable": "不可用",
            "error": "执行异常",
            "not_applicable": "不适用",
        }.get(status, status or "未知")

    def _populate_asset_table(self) -> None:
        if hasattr(self,"_nov_asset_page"):return self._modern_asset_populate()
        return Layout3a2Mixin._populate_asset_table(self)

    def _refresh_asset_category_buttons(self) -> None:
        counts = {"全部对象": len(self._asset_items)}
        for item in self._asset_items:
            counts[item.object_type_label] = counts.get(item.object_type_label, 0) + 1
        labels = ["全部对象", "vCenter", "Cluster", "ESXi", "Datastore", "VM"]
        for label in labels:
            button = self.asset_category_buttons.get(label)
            if button is None:
                button = QPushButton()
                button.clicked.connect(lambda _checked=False, selected=label: self._select_asset_category(selected))
                self.asset_category_buttons[label] = button
                self.asset_category_bar.addWidget(button)
            button.setText(f"{label} {counts.get(label, 0)}")
            button.setProperty("active", label == self.asset_type_filter.currentText())
            button.style().unpolish(button)
            button.style().polish(button)

    def _select_asset_category(self, selected: str) -> None:
        self.asset_type_filter.setCurrentText(selected)
        self._populate_asset_table()

    @staticmethod
    def _asset_headers(selected: str) -> list[str]:
        if selected == "ESXi":
            return ["ESXi 主机", "集群 / 位置", "型号与版本", "连接状态 / 来源"]
        if selected == "VM":
            return ["虚拟机", "所属主机 / 集群", "电源状态", "其他属性"]
        if selected == "Datastore":
            return ["数据存储", "归属范围", "类型 / 容量 / 使用率", "其他属性"]
        if selected == "Cluster":
            return ["集群", "归属范围", "主机数 / HA / DRS", "其他属性"]
        if selected == "vCenter":
            return ["vCenter", "地址 / 位置", "版本", "最近采集"]
        return ["对象类型", "对象名称", "位置", "关键属性"]

    def _asset_row_values(self, item: PlatformAssetItem, selected: str) -> list[str]:
        detail = self._friendly_asset_detail(item.detail)
        if selected == "VM":
            return [item.object_name, item.location, self._power_state_text(detail), detail]
        if selected in {"ESXi", "Datastore", "Cluster", "vCenter"}:
            return [item.object_name, item.location, detail, f"采集记录 {item.run_id}"]
        return [item.object_type_label, item.object_name, item.location, detail]

    @staticmethod
    def _friendly_asset_detail(detail: str) -> str:
        return str(detail or "未记录").replace("poweredOn", "已开机").replace("poweredOff", "已关机").replace("suspended", "已挂起")

    def _power_state_text(self, detail: str) -> str:
        if "已开机" in detail:
            return "已开机"
        if "已关机" in detail:
            return "已关机"
        if "已挂起" in detail:
            return "已挂起"
        return "未记录"

    def _asset_selection_changed(self, row: int, *_args) -> None:
        rows = getattr(self, "_asset_display_rows", [])
        if 0 <= row < len(rows):
            self._show_asset_detail(rows[row])

    def _show_asset_detail(self, item: PlatformAssetItem) -> None:
        return Layout3a2Mixin._show_asset_detail(self ,item)

    def _populate_vcenter_center(self, archives=None, archive_histories=None) -> None:
        return EnvironmentArchiveMixin._populate_vcenter_center(self, archives, archive_histories)

    def _status_badge_key(self, status: str, score: float | None = None) -> str:
        lowered = (status or "").lower()
        if lowered == "success":
            return "success"
        if lowered in {"failed", "error"}:
            return "danger"
        if lowered in {"running", "pending"}:
            return "info"
        if lowered in {"offline", "disabled"}:
            return "offline"
        return "unknown"

    def _run_status_text(self, status: str) -> str:
        return {
            "success": "评估完成",
            "failed": "评估失败",
            "running": "评估中",
            "pending": "等待执行",
        }.get(status or "", "未知")

    def _connection_status_text(self, status: str) -> str:
        return "未实时检测"

    def _health_label(self, score: float | None) -> str:
        # Historical numeric scores are not a health-state classifier.
        return "查看最近报告" if score is not None else "评估受限"

    def _populate_history_compare(self, comparison: HistoryComparison) -> None:
        self._history_comparison = comparison
        self._populate_history_options(comparison)
        self._render_history_comparison(comparison)

    def _populate_history_options(self, comparison: HistoryComparison) -> None:
        """下拉选项只包含当前 vCenter 环境的记录，避免跨环境任意组合两条巡检。"""
        if not hasattr(self, "baseline_run_combo"):
            return
        self._history_combo_updating = True
        for combo in (self.baseline_run_combo, self.comparison_run_combo):
            combo.blockSignals(True)
            combo.clear()
            for option in comparison.run_options:
                combo.addItem(self._history_option_label(option), option.run_id)
            combo.blockSignals(False)

        def select(combo: QComboBox, run_id: str) -> None:
            if not run_id:
                return
            for index in range(combo.count()):
                if combo.itemData(index) == run_id:
                    combo.setCurrentIndex(index)
                    return

        select(self.baseline_run_combo, comparison.baseline_run_id)
        select(self.comparison_run_combo, comparison.comparison_run_id)
        self._history_combo_updating = False

    def _history_combo_changed(self) -> None:
        if self._history_combo_updating:
            return
        baseline = self.baseline_run_combo.currentData()
        comparison = self.comparison_run_combo.currentData()
        self._refresh_history_scope = self._workbench_request_scope(self._db_path().expanduser().resolve())
        self._refresh_history_selection = (str(baseline or ""), str(comparison or ""))
        self.history_content.hide()
        self.history_empty.show()
        self.history_empty_text.setText("正在加载历史对比…")
        self._refresh_all_data()

    def _history_option_label(self,option):
        return local_time(option.timestamp)+" · "+self._short_task(option.run_id)

    @staticmethod
    def _history_summary_without_score(text: str) -> str:
        parts = [part.strip() for part in str(text or "").split("；")]
        filtered = [part for part in parts if "健康评分" not in part and "评分" not in part]
        return "；".join(filtered) or "已选择两次评估，可查看风险和资产变化。"

    @staticmethod
    def _history_scope_text(comparison: HistoryComparison) -> str:
        scope = str(getattr(comparison, "environment_label", "") or "").strip()
        return f"对比范围：{scope}" if scope else ""

    def _legacy_render_history_comparison(self, comparison: HistoryComparison) -> None:
        summary_text = self._history_summary_without_score(comparison.summary_text)
        scope_text = self._history_scope_text(comparison)
        if scope_text and comparison.state != "empty":
            summary_text = f"{scope_text}；{summary_text}"
        self.history_summary_label.setText(summary_text)
        if comparison.state == "empty":
            self.history_empty_text.setText("暂无评估数据，完成首次评估后可查看历史趋势。")
            self.history_empty.show()
            self.history_content.hide()
            return
        if comparison.state != "ready":
            # single_run / environment_mismatch / run_unavailable：只展示明确提示，不渲染任何差异。
            self.history_empty_text.setText(str(comparison.summary_text or "暂无可比的历史巡检记录。"))
            self.history_empty.show()
            self.history_content.hide()
            return

        self.history_empty.hide()
        self.history_content.show()
        metric_map = {
            "P1": (comparison.risk_counts.get("P1"), "count"),
            "P2": (comparison.risk_counts.get("P2"), "count"),
            "P3": (comparison.risk_counts.get("P3"), "count"),
            "host": (comparison.asset_counts.get("host"), "count"),
            "vm": (comparison.asset_counts.get("vm"), "count"),
            "datastore": (comparison.asset_counts.get("datastore"), "count"),
        }
        for key, (delta, mode) in metric_map.items():
            if delta is None:
                self.history_metric_labels[key].setText("--")
                self.history_metric_subtitles[key].setText("无对比")
                continue
            self.history_metric_labels[key].setText(self._history_metric_text(delta))
            self.history_metric_subtitles[key].setText(self._delta_text(delta, mode))
        self._populate_history_risk_changes()
        self._populate_history_asset_changes()

    def _render_history_comparison(self,comparison):
        return Layout3a2Mixin._render_history_comparison(self,comparison)

    def _history_metric_text(self, delta) -> str:
        baseline = "--" if delta.baseline in (None, "") else str(delta.baseline)
        comparison = "--" if delta.comparison in (None, "") else str(delta.comparison)
        return f"{baseline} → {comparison}"

    def _delta_text(self, delta, mode: str = "count") -> str:
        value = delta.delta
        if value in (None, ""):
            return "无对比"
        try:
            number = float(value)
        except (TypeError, ValueError):
            return str(value)
        if number == 0:
            return "无变化"
        shown = int(abs(number)) if float(abs(number)).is_integer() else round(abs(number), 2)
        return f"增加 {shown}" if number > 0 else f"减少 {shown}"

    def _populate_history_risk_changes(self) -> None:
        return Layout3a2Mixin._populate_history_risk_changes(self)

    def _history_risk_filter_changed(self) -> None:
        self._history_risk_page = 0
        self._populate_history_risk_changes()

    def _change_history_page(self, category: str, delta: int) -> None:
        name = f"_history_{category}_page"
        current = int(getattr(self, name, 0) or 0)
        setattr(self, name, max(0, current + delta))
        self._render_history_page(category)

    def _render_history_page(self, category: str) -> None:
        return Layout3a2Mixin._render_history_page(self ,category)

    def _add_history_risk_item(self, item: HistoryRiskChangeItem) -> None:
        entry = QListWidgetItem()
        entry.setSizeHint(QSize(480, 58))
        self.history_risk_list.addItem(entry)
        card = QFrame()
        card.setObjectName("historyRow")
        layout = QHBoxLayout(card)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(12)
        change = QLabel(item.change_status_label)
        change.setObjectName("historyChange")
        change.setFixedWidth(92)
        layout.addWidget(change)
        layout.addWidget(risk_badge(item.risk_level))
        title = QLabel(item.title)
        title.setObjectName("historyIssue")
        title.setWordWrap(False)
        layout.addWidget(title, 3)
        target = QLabel(f"{item.object_type_label} · {item.object_name}")
        target.setObjectName("mutedText")
        target.setWordWrap(False)
        layout.addWidget(target, 2)
        self.history_risk_list.setItemWidget(entry, card)

    def _populate_history_asset_changes(self) -> None:
        return Layout3a2Mixin._populate_history_asset_changes(self)

    def _add_history_asset_item(self, item: HistoryAssetChangeItem) -> None:
        entry = QListWidgetItem()
        entry.setSizeHint(QSize(420, 56))
        self.history_asset_list.addItem(entry)
        card = QFrame()
        card.setObjectName("historyRow")
        layout = QHBoxLayout(card)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(12)
        layout.addWidget(status_badge(self._history_asset_status_key(item.change_status), item.change_status_label))
        body = QLabel(f"{item.object_type_label} · {item.object_name}")
        body.setWordWrap(False)
        layout.addWidget(body, 2)
        location = QLabel(item.location or "未记录")
        location.setObjectName("mutedText")
        layout.addWidget(location, 3)
        self.history_asset_list.setItemWidget(entry, card)

    def _history_asset_status_key(self, status: str) -> str:
        return {"new": "success", "removed": "warning", "persistent": "info"}.get(status, "info")

    def _engineer_report_selection_changed(self) -> None:
        item = self._selected_report_item()
        if self._is_product_report_item(item):
            self._product_report_selected(item)
            return
        if item is None:
            self.report_detail.setText(ui_text("请选择左侧报告。"))
            self.open_selected_report_button.setEnabled(False)
            self.open_selected_dir_button.setEnabled(False)
            self.report_copy_path_button.setEnabled(False)
            self.report_word_button.setEnabled(False)
            self.report_pdf_button.setEnabled(False)
            self.delete_report_button.setEnabled(False)
            return
        self.open_selected_report_button.setEnabled(bool(item.report_path))
        self.open_selected_report_button.setText("打开报告")
        self.open_selected_dir_button.setEnabled(item.report_dir.exists())
        self.report_copy_path_button.setEnabled(True)
        self.report_word_button.setEnabled(self._word_report_path_for_item(item) is not None)
        self.report_pdf_button.setEnabled(self._pdf_report_path_for_item(item) is not None)
        self.delete_report_button.setEnabled(True)
        if self._is_log_report_item(item):
            assets = item.asset_summary
            findings = "\n".join(f"- {text}" for text in item.top_risks[:5]) or "- 暂无诊断摘要"
            self.report_detail.setText(
                ui_text("\n".join(
                    [
                        f"报告标题：{item.title}",
                        f"客户名称：{item.customer_name}",
                        f"分析时间：{item.assessment_time or '暂无数据'}",
                        f"报告状态：{item.status}",
                        f"报告格式：{item.report_type}",
                        "",
                        f"日志文件：{assets.get('LogFile', 0)}",
                        f"关键证据：{assets.get('Evidence', 0)}",
                        f"待补充材料：{assets.get('Supplemental', 0)}",
                        f"建议处理项：{assets.get('Recommendation', 0)}",
                        "",
                        "诊断摘要：",
                        findings,
                        "",
                        f"说明：{item.history_summary}",
                        f"完整报告路径：{item.report_path or item.report_dir}",
                    ]
                ))
            )
            return
        if self._is_upgrade_report_item(item):
            assets = item.asset_summary
            findings = "\n".join(f"- {text}" for text in item.top_risks[:5]) or "- 未发现阻塞项"
            self.report_detail.setText(
                ui_text("\n".join(
                    [
                        f"报告标题：{item.title}",
                        f"客户名称：{item.customer_name}",
                        f"检查范围：{item.site_name}",
                        f"检查时间：{item.assessment_time or '暂无数据'}",
                        f"报告状态：{item.status}",
                        f"报告格式：{item.report_type}",
                        "",
                        f"主机：{assets.get('Host', 0)} · 设备：{assets.get('Device', 0)} · 通过：{assets.get('Passed', 0)} · 阻塞：{assets.get('Failed', 0)} · 待核对：{assets.get('Unknown', 0)}",
                        "",
                        "阻塞与重点项：",
                        findings,
                        "",
                        f"说明：{item.history_summary}",
                        f"完整报告路径：{item.report_path or item.report_dir}",
                    ]
                ))
            )
            return
        risk_total = actionable_risk_total(item.risk_summary)
        risks = " · ".join(f"{level} {item.risk_summary.get(level, 0)}" for level in ("P1", "P2", "P3"))
        optimization_total = int(item.risk_summary.get("P4", 0) or 0)
        assets = item.asset_summary
        top_risks = "\n".join(f"- {text}" for text in item.top_risks[:5]) or "- 暂无 TOP 风险"
        self.report_detail.setText(
            ui_text("\n".join(
                [
                    f"报告标题：{item.title}",
                    f"客户名称：{item.customer_name}",
                    f"评估时间：{item.assessment_time or '暂无数据'}",
                    f"报告状态：{item.status}",
                    f"报告格式：{item.report_type}",
                    "",
                    f"健康状态：{self._caliber_label(item)}",
                    f"问题类别：{risks} · 总计 {risk_total} · 去重涉及对象 {item.customer_caliber.get('affected_total', '—')}",
                    f"资产摘要：Host {assets.get('Host', 0)} · VM {assets.get('VM', 0)} · Datastore {assets.get('Datastore', 0)}",
                    "",
                    "TOP 风险：",
                    top_risks,
                    "",
                    f"历史对比摘要：{item.history_summary or '暂无历史对比摘要'}",
                    f"完整报告路径：{item.report_path or item.report_dir}",
                ]
            ))
        )

    def _report_selection_changed(self,*args):
        if hasattr(self,"_nov_report_page"):return self._modern_report_selected(*args)
        return Layout3a2Mixin._report_selection_changed(self,*args)

    def _clear_layout(self, layout) -> None:
        while layout.count():
            item = layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.setParent(None)
                widget.deleteLater()

    def _validate_rulepack(self) -> None:
        result = self.service.validate_rulepack(Path(self.rulepack_path_input.path_value() or DesktopInspectionConfig().rulepack_path))
        self.rulepack_status_label.setText("可用" if result.valid else "校验失败")
        self.rulepack_validation_result.setText(result.message)
        self.rulepack_validation_result.show()

    def _open_current_report(self) -> None:
        if not self.current_result:
            return
        if hasattr(self.current_result, "modules"):
            path = self._available_product_reports(self.current_result.run_id).get("HTML")
            if path is not None:
                self._open_path_safe(path)
            return
        path = self._available_standard_reports(self.current_result).get("HTML")
        if path is not None:
            self._open_path_safe(path)
            return
        QMessageBox.information(self, "HTML 报告未生成", hide_rule_ids(self.current_result.html_error or "当前巡检未生成 HTML 报告。"))

    def _open_current_word_report(self) -> None:
        if not self.current_result:
            return
        if hasattr(self.current_result, "modules"):
            path = self._available_product_reports(self.current_result.run_id).get("Word")
            if path is not None:
                self._open_path_safe(path)
            return
        path = self._available_standard_reports(self.current_result).get("Word")
        if path is not None:
            self._open_path_safe(path)
            return
        QMessageBox.information(self, "Word 报告未生成", hide_rule_ids(self.current_result.docx_error or "当前巡检未生成 Word 报告。"))

    def _open_current_pdf_report(self) -> None:
        if not self.current_result:
            return
        if hasattr(self.current_result, "modules"):
            path = self._available_product_reports(self.current_result.run_id).get("PDF")
            if path is not None:
                self._open_path_safe(path)
            return
        path = self._available_standard_reports(self.current_result).get("PDF")
        if path is not None:
            self._open_path_safe(path)
            return
        QMessageBox.information(self, "PDF 报告未生成", hide_rule_ids(self.current_result.pdf_error or "当前巡检未生成 PDF 报告。"))

    def _open_current_report_dir(self) -> None:
        if self.current_result:
            self._open_path_safe(self.current_result.report_dir)

    def _open_current_log_html_report(self) -> None:
        if self.current_log_result:
            self._open_path_safe(self.current_log_result.html_path)

    def _open_current_log_word_report(self) -> None:
        if self.current_log_result:
            self._open_path_safe(self.current_log_result.docx_path)

    def _open_current_log_report_dir(self) -> None:
        if self.current_log_result:
            self._open_path_safe(self.current_log_result.report_dir)

    def _open_current_upgrade_html_report(self) -> None:
        if self.current_upgrade_result and self.current_upgrade_result.html_path:
            self._open_path_safe(self.current_upgrade_result.html_path)

    def _open_selected_history_report(self) -> None:
        path = self._report_formats(self._selected_report_item()).get("HTML")
        if path is not None:
            self._open_path_safe(path)

    def _open_selected_word_report(self) -> None:
        item = self._selected_report_item()
        word_path = self._word_report_path_for_item(item) if item else None
        if word_path:
            self._open_path_safe(word_path)
            return
        QMessageBox.information(self, "Word 报告未生成", "当前报告目录中没有可打开的 Word 报告。")

    def _open_selected_pdf_report(self) -> None:
        item = self._selected_report_item()
        pdf_path = self._pdf_report_path_for_item(item) if item else None
        if pdf_path:
            self._open_path_safe(pdf_path)
            return
        QMessageBox.information(self, "PDF 报告未生成", "当前报告目录中没有可打开的 PDF 报告。")

    def _open_selected_history_dir(self) -> None:
        item = self._selected_report_item()
        if item:
            self._open_path_safe(item.report_dir)

    def _copy_selected_report_path(self) -> None:
        item = self._selected_report_item()
        if not item:
            return
        QApplication.clipboard().setText(str(item.report_path or item.report_dir))

    def _delete_selected_inspection_run(self) -> None:
        item = self._selected_report_item()
        if not item or not item.run_id or self._is_log_report_item(item):
            QMessageBox.information(self, "无法删除", "请选择一条健康巡检记录。日志分析报告不在此处删除。")
            return
        reply = QMessageBox.question(
            self,
            "删除巡检记录",
            "确认删除选中的健康巡检记录及对应报告目录？此操作不会删除程序、配置或其他巡检记录。",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        report_root = Path(self.default_report_dir_input.path_value() or self.report_dir_input.path_value() or DesktopInspectionConfig().report_output_dir)
        result = self.service.delete_inspection_run(self._db_path(), item.run_id, delete_report_files=True, report_output_dir=report_root)
        if result.deleted:
            QMessageBox.information(self, "删除完成", hide_rule_ids(result.message))
            self._refresh_all_data()
            return
        QMessageBox.warning(self, "删除失败", hide_rule_ids(result.message))

    def _remove_selected_report(self) -> None:
        item = self._selected_report_item()
        if self._is_product_report_item(item):
            return
        if item is None:
            return
        reply = QMessageBox.question(
            self,
            "从报告中心移除",
            "此操作仅隐藏当前报告中心条目，不会删除报告文件、巡检记录、风险历史或资产快照。确认移除吗？",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        if self.service.remove_report_center_item(self._db_path(), item):
            self._refresh_all_data()
            return
        QMessageBox.warning(self, "移除失败", "未能保存报告中心的隐藏状态，请稍后重试。")

    def _selected_report_item(self) -> ReportCenterItem | None:
        return Layout3a2Mixin._selected_report_item(self)

    def _word_report_path_for_item(self, item: ReportCenterItem | None) -> Path | None:
        return self._report_formats(item).get("Word")

    def _pdf_report_path_for_item(self, item: ReportCenterItem | None) -> Path | None:
        return self._report_formats(item).get("PDF")

    def _is_log_report_item(self, item: ReportCenterItem) -> bool:
        return item.report_type in {
            "日志分析 HTML 报告",
            "日志分析 Word 报告",
            "日志排查 HTML 报告",
            "日志排查 Word 报告",
            "日志粗排查 HTML 报告",
            "日志粗排查 Word 报告",
        }

    def _is_upgrade_report_item(self, item: ReportCenterItem) -> bool:
        return item.report_type.startswith('升级兼容性 ')

    def _selected_report_path(self, table: QTableWidget) -> Path | None:
        row = table.currentRow()
        if row < 0:
            return None
        item = table.item(row, min(5, table.columnCount() - 1))
        if item and item.data(Qt.UserRole):
            return Path(item.data(Qt.UserRole))
        if table.columnCount() > 6:
            item = table.item(row, 6)
            if item and item.text():
                return Path(item.text())
        return None

    def _open_path_safe(self, path: Path | None) -> None:
        if path is None:
            return
        try:
            target = Path(path)
            if target.is_dir():
                self.service.open_report_dir(target)
            elif target.suffix.casefold() == ".pdf":
                from vstacklens.desktop.pdf_reader import PdfReaderDialog

                PdfReaderDialog(target, self).exec()
            else:
                self.service.open_report(target)
        except Exception as exc:
            QMessageBox.warning(self, "打开失败", hide_rule_ids(str(exc)))

    def _open_runtime_log_dir(self) -> None:
        self._open_path_safe(runtime_log_path().parent)

    def _copy_runtime_log_path(self) -> None:
        QApplication.clipboard().setText(str(runtime_log_path()))
        QMessageBox.information(self, "日志路径", "日志路径已复制到剪贴板。")

    def _choose_report_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择报告输出目录", self.report_dir_input.path_value() or ".")
        if path:
            self.report_dir_input.set_path_value(path)

    def _choose_log_bundle(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择 VMware support bundle 日志包", ".", "ZIP 日志包 (*.zip);;所有文件 (*)")
        if path:
            self.log_bundle_input.set_path_value(path)

    def _choose_log_report_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择日志分析报告输出目录", self.log_report_dir_input.path_value() or ".")
        if path:
            self.log_report_dir_input.set_path_value(path)

    def _choose_upgrade_bundle(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择 VMware support bundle", ".", "Support bundle (*.zip *.tgz *.tar *.gz);;所有文件 (*)")
        if path:
            self.upgrade_bundle_input.set_path_value(path)

    def _choose_upgrade_report_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择升级兼容性报告输出目录", self.upgrade_report_dir_input.path_value() or ".")
        if path:
            self.upgrade_report_dir_input.set_path_value(path)

    def _choose_default_report_dir(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择默认报告输出目录", self.default_report_dir_input.path_value() or ".")
        if path:
            self.default_report_dir_input.set_path_value(path)
            self._nov_save_cfg_field('report_output_dir',Path(path))

    def _choose_rulepack_path(self) -> None:
        path = QFileDialog.getExistingDirectory(self, "选择本地规则包目录", self.rulepack_path_input.path_value() or ".")
        if path:
            self.rulepack_path_input.set_path_value(path)
            self._nov_save_cfg_field('rulepack_path',Path(path))

    def _choose_db_path(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self,
            "选择 SQLite 数据库",
            self.db_path_input.path_value() or str(DesktopInspectionConfig().db_path),
            "SQLite DB (*.db);;All Files (*)",
        )
        if path:
            self.db_path_input.set_path_value(path)
            self._nov_save_cfg_field('db_path',Path(path))

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt override name.
        self._safe_close(event)


def main() -> None:
    log_path = configure_runtime_logging()
    app = QApplication(sys.argv)
    app.vstacklens_owns_event_loop = True
    app.setQuitOnLastWindowClosed(False)
    app.setWindowIcon(QIcon(str(app_icon_path())))
    configure_chinese_font(app)
    service = InspectionService()
    config = service.initialize_local_workspace()
    apply_application_theme(app, config.ui_theme)
    LOGGER.info(
        "Desktop startup version=%s config_path=%s db_path=%s report_dir=%s log_path=%s runtime_mode=%s executable=%s",
        APP_VERSION,
        service.config_path,
        config.db_path,
        config.report_output_dir,
        log_path,
        runtime_mode(),
        sys.executable,
    )
    login = LoginWindow()
    windows = []

    def show_main_after_login():
        try:
            window = MainWindow(service=service, auth_service=login.auth_service,
                                current_username=login.logged_in_username)
            window.show()
            windows.append(window)
            login.accept()
        except Exception:
            LOGGER.exception("Desktop main window startup failed")
            login.startup_failed()

    if hasattr(login, "set_startup_callback"):
        login.set_startup_callback(show_main_after_login)
    if login.exec() != QDialog.Accepted or not login.authenticated:
        sys.exit(0)
    if windows:
        window = windows[0]
    else:  # Compatibility for an embedded / test login implementation.
        window = MainWindow(service=service, auth_service=login.auth_service, current_username=login.logged_in_username)
        window.show()
    QTimer.singleShot(0, window.show_default_password_warning_if_needed)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
