"""Window frame shared by the November pages; scope comes from saved archives."""
from PySide6.QtCore import Qt,QTimer
from PySide6.QtWidgets import QFrame,QWidget,QHBoxLayout,QVBoxLayout,QLabel,QPushButton,QMenu,QProgressBar,QSizePolicy
from vstacklens.desktop.theme import SIZES
from vstacklens.desktop.ui_components import BandController,action,label,layout_band


class WorkbenchMixin:
    def _arrange_page_actions(self,root=None):
        # November pages place their actions explicitly. The legacy sweep also
        # visits hidden compatibility panels and would move unrelated actions.
        return
    def _build_sidebar_header(self, layout):
        from vstacklens import __version__
        from vstacklens.desktop.navigation_icons import navigation_icon

        brand = QHBoxLayout()
        mark = QLabel()
        mark.setObjectName("brandMark")
        mark.setFixedSize(32, 32)
        mark.setAlignment(Qt.AlignCenter)
        mark.setPixmap(navigation_icon("brand", size=20, color="#FFFFFF").pixmap(20, 20))
        brand.addWidget(mark)
        names = QVBoxLayout()
        names.setSpacing(2)
        title = QLabel("VStackLens")
        title.setObjectName("brandTitle")
        names.addWidget(title)
        meta = QLabel(f"vSphere 巡检运维 · {__version__}")
        meta.setObjectName("brandMeta")
        names.addWidget(meta)
        brand.addLayout(names, 1)
        layout.addLayout(brand)
        card = QFrame()
        card.setObjectName("environmentCard")
        body = QVBoxLayout(card)
        body.setContentsMargins(6, 4, 6, 6)
        body.setSpacing(3)
        self.environment_picker = QPushButton()
        self.environment_picker.setObjectName("environmentPicker")
        self.environment_picker.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Fixed)
        body.addWidget(self.environment_picker)
        from vstacklens.desktop.widgets import ElidingLabel
        identity = QHBoxLayout()
        identity.setContentsMargins(4, 0, 4, 0)
        identity.setSpacing(5)
        self.environment_meta = ElidingLabel("", plain_text=True)
        self.environment_meta.setObjectName("sidebarEnvironmentMeta")
        self.environment_version = label("", "muted")
        self.environment_version.setObjectName("sidebarEnvironmentMeta")
        identity.addWidget(self.environment_meta, 1)
        identity.addWidget(self.environment_version, alignment=Qt.AlignRight)
        body.addLayout(identity)
        self.global_run_chip = action("", self._open_active_inspection, quiet=True)
        self.global_run_chip.setObjectName("sidebarRunLink")
        self.global_run_chip.hide()
        body.addWidget(self.global_run_chip, alignment=Qt.AlignLeft)
        layout.addWidget(card)
        self._environment_tab_signature = None

    def _build_sidebar_footer(self, layout):
        footer = QFrame()
        footer.setObjectName("sidebarFooter")
        row = QHBoxLayout(footer)
        row.setContentsMargins(0, 0, 0, 0)
        self.sidebar_theme_button = action("", self._toggle_sidebar_theme, quiet=True)
        self.sidebar_theme_button.setObjectName("sidebarTheme")
        self.sidebar_theme_button.setFixedHeight(SIZES["navigation_row"])
        row.addWidget(self.sidebar_theme_button, 1)
        layout.addWidget(footer)
        self._sync_sidebar_theme()

    def _sync_sidebar_theme(self):
        from vstacklens.desktop.navigation_icons import navigation_icon
        from vstacklens.desktop.theme import current_theme
        control = self.__dict__.get("sidebar_theme_button")
        if control is not None:
            dark = current_theme() == "dark"
            control.setText("切换浅色" if dark else "切换深色")
            control.setIcon(navigation_icon("theme_light" if dark else "theme_dark"))

    def _toggle_sidebar_theme(self):
        data = "light" if self.ui_theme_combo.currentData() == "dark" else "dark"
        self.ui_theme_combo.setCurrentIndex(self.ui_theme_combo.findData(data))
        self._sync_sidebar_theme()

    def _init_workbench(self):
        self._ui_band = layout_band(self.pages.width() - 36)
        self._band_controller = BandController(self.pages)
        self._band_controller.changed.connect(self._workbench_band_changed)
        self._environment_groups = ()
        self._active_environment_group = None
        self._environment_group_key = None
        self._inspection_group_key = None
        self._workbench_db = None
        self._workbench_sync_target = False
        self._keep_inspection_target = False
        self._sync_environment_tabs()
        self._update_global_run_chip()

    def _workbench_band_changed(self,band):
        self._ui_band=band
        fn=getattr(self,'_apply_page_band',None)
        if callable(fn):fn(band)

    def _global_start(self):
        if not getattr(self, "_environment_archives", []):
            self._edit_environment(None)
            return
        if self._environment_id:
            self._select_inspection_environment(self._environment_id, group_key=self._environment_group_key)
        self._open_standard_inspection()

    def _open_active_inspection(self):
        self._open_standard_inspection()
        if self.__dict__.get('_bp_worker') is not None:
            self._nov_inspection_tabs.setCurrentIndex(1)
            self._deep_modes.setCurrentIndex(1)
        elif self.__dict__.get('_deep_worker') is not None:
            self._nov_inspection_tabs.setCurrentIndex(1)
            self._deep_modes.setCurrentIndex(0)

    def _group_for_archive(self, environment_id, group_key=None):
        from vstacklens.application.environment_groups import select_environment_group

        database = self.__dict__.get("_workbench_db")
        if database is None or database != self._db_path().expanduser().resolve():
            return None
        groups = self.__dict__.get("_environment_groups", ())
        if group_key is not None:
            matching = next((group for group in groups if group.key == group_key), None)
            if matching is None or (environment_id and environment_id not in matching.member_ids):
                return None
            return matching
        if not environment_id:
            return None
        return select_environment_group(groups, environment_id=environment_id)

    def _workbench_request_scope(self, db):
        previous_db = self.__dict__.get("_workbench_db")
        if previous_db is not None and previous_db != db:
            return db, None, None
        product = getattr(self, "_product_scope_target_id", None)
        environment = self._environment_id
        group = self.__dict__.get("_active_environment_group")
        if product is None and group and group.representative_id == environment:
            return db, environment, None, group.key
        return db, environment, product

    def _set_workbench_group(self, group, environment_id=None):
        self._active_environment_group = group
        self._environment_group_key = group.key if group else None
        self._environment_id = group.representative_id if group else environment_id

    def _clear_target_credentials(self):
        self.password_input.clear()
        practice = self.__dict__.get("_bp_panel")
        if practice is not None:
            practice.password.clear()
        if hasattr(self, "_product_credentials"):
            self._clear_product_credentials()
        if self.__dict__.get("deep_password") is not None and self.__dict__.get("_deep_worker") is None:
            self.deep_password.clear()
            self._deep_base = {}
            self._deep_identity = None
            self._deep_rebuild_hosts()
            self._deep_summary_changed()
            self._deep_show_form()

    def _waiting_for_group_choice(self, request):
        return self.__dict__.get("_retired_group_scope") == (
            request.db_path, request.group_key, request.db_signature,
        )

    def _workbench_group_retired(self, request, groups):
        source = self.sender()
        if self._batch_closing or source is None or source not in (self._data_refresh_worker, self._report_scan_worker):
            return
        if request != self._desktop_refresh_request() or self._data_refresh_pending:
            return
        old = self._active_environment_group
        if old is None or old.db_path != request.db_path or old.key != request.group_key:
            return
        if old.representative_id != request.environment_id or any(item.db_path != request.db_path for item in groups):
            return
        # Verified in a previous read; never reinterpret a caller-supplied key.
        held = self.__dict__.get("_retired_group_scope")
        previously_held = held is not None and held[:2] == (request.db_path, old.key)
        if not previously_held and old not in self._environment_groups:
            return
        self._environment_groups = tuple(groups)
        self._retired_group_scope = (request.db_path, old.key, request.db_signature)
        self._refresh_history_scope = None
        self._refresh_history_selection = None
        self._browse_scope = None
        self._browse_run_id = None
        self._historical_view = None
        self._pending_product_route = None
        self._nov_product_run_id = None
        self._product_result_run_id = None
        self._last_desktop_display_result = None
        self._data_refresh_last = None
        self._home_render_scope = None
        if not self._inspection_is_running():
            self._clear_target_credentials()
            self._inspection_environment_id = None
            self._inspection_group_key = None
            self._inspection_profile_signature = None
        self._show_data_loading()
        self._sync_environment_tabs()
        self._populate_environment_picker()
        self._nov_standard_form_changed()
        candidates = [item for item in groups if old.representative_id in item.member_ids]
        retrying = self.__dict__.get("_automatic_group_retry") == old.key
        if len(candidates) == 1 and not retrying:
            next_group = candidates[0]
            still_current = next_group.instance_uuid == old.instance_uuid
            known_subset = next_group.instance_uuid is None and set(next_group.run_ids).issubset(old.run_ids)
            if not next_group.run_ids or still_current or known_subset:
                self._automatic_group_retry = next_group.key
                self._select_workbench_environment(next_group.representative_id, group_key=next_group.key)
                return
        # A different/ambiguous instance requires an explicit new tab choice.
        # Keep the old key pinned so navigation cannot fall back to a global read.
        self._show_data_error("所选环境组资料已变化，请重新选择环境")
        self._nov_history_stack.hide()
        self._nov_history_message.setText("请选择环境")
        self._nov_history_message.show()
        self.environment_picker.setFocus()

    def _adopt_result_group(self, result):
        from dataclasses import replace

        db = result.request.db_path
        old_db = self.__dict__.get("_workbench_db")
        old_target = self._environment_id
        if old_db is not None and old_db != db:
            self._product_scope_target_id = None
            self._inspection_environment_id = None
            self._inspection_profile_signature = None
            self._inspection_group_key = None
            self._clear_target_credentials()
        self._workbench_db = db
        self._retired_group_scope = None
        self._automatic_group_retry = None
        self._nov_history_stack.show()
        self._environment_groups = tuple(getattr(result, "environment_groups", ()) or ())
        self._workbench_archives = tuple(result.archives)
        if result.request.product_target_id:
            self._set_workbench_group(None)
            return result
        group = getattr(result, "active_group", None)
        if group is None:
            self._set_workbench_group(None, result.request.environment_id)
            return result
        self._set_workbench_group(group)
        self._workbench_sync_target = (
            not self._keep_inspection_target
            and self._inspection_environment_id in (None, old_target, group.representative_id)
            and (
                self._inspection_environment_id != group.representative_id
                or self._inspection_group_key != group.key
            )
        )
        # The initial unscoped request has already read this exact validated
        # group. Keep its real fingerprints and avoid another full refresh.
        resolved = replace(result.request, environment_id=group.representative_id, group_key=group.key)
        self._data_refresh_scope = resolved.scope
        return replace(result, request=resolved)

    def _select_workbench_environment(self, environment_id, *, group_key=None):
        group = self._group_for_archive(environment_id, group_key)
        if group_key is not None and group is None:
            return
        target_id = group.representative_id if group else environment_id
        selected_key = group.key if group else None
        unchanged = (
            target_id == self._environment_id and selected_key == self._environment_group_key
            and self._product_scope_target_id is None
        )
        if unchanged:
            return
        self._keep_inspection_target = False
        self._product_scope_target_id = None
        self._set_workbench_group(group, target_id)
        if not self._inspection_is_running():
            self._select_inspection_environment(target_id, group_key=selected_key)
        self._sync_environment_tabs()
        self._refresh_all_data()

    def _environment_tab_entries(self):
        from vstacklens.application.report_names import environment_display_name

        groups = self.__dict__.get("_environment_groups", ())
        if groups or self.__dict__.get("_retired_group_scope") is not None:
            return tuple((g.key, g.representative_id, g.display_name) for g in groups)
        return tuple(
            (None, env.environment_id, environment_display_name(env.name, env.address))
            for env in self._environment_archives
        )

    def _sync_environment_tabs(self):
        from vstacklens.desktop.navigation_icons import COUNT_ROLE
        if not hasattr(self, "environment_picker"):
            return
        data = getattr(self, "_home_data", {}) or {}
        count = (data.get("caliber") or {}).get("problem_count")
        self.nav.item(self.nav_rows["risk_center"]).setData(COUNT_ROLE, count if count else None)
        assets = getattr(self, "_asset_records", ())
        self.nav.item(self.nav_rows["asset_center"]).setData(COUNT_ROLE, len(assets) if assets else None)

        entries = self._environment_tab_entries()
        selected_key = self.__dict__.get("_environment_group_key")
        active = next((entry for entry in entries if (entry[0] == selected_key if entry[0] else entry[1] == self._environment_id)), None)
        env = next((env for env in self._environment_archives if env.environment_id == self._environment_id), None)
        product_id = self._product_scope_target_id
        product = next((target for target in self._product_targets if target.target_id == product_id), None)
        facts = data.get("facts") or {}
        version = facts.get("version") if data.get("environment_id") == self._environment_id else None
        version_caption = ""
        if product:
            title = product.name
            identity = f"{product.product.upper()} · {product.host}"
            tooltip = f"{product.customer_name} / {product.site_name} · {title} · {identity}"
        else:
            title = env.name if env else active[2] if active else "选择环境"
            identity = env.address if env else ""
            version_caption = f"vCenter {version}" if version else ""
            tooltip = " / ".join(filter(None, [env.customer_name if env else "", active[2] if active else ""]))
        available_width = max(100, self.sidebar.width() - 62)
        self.environment_picker.setText("● " + self.environment_picker.fontMetrics().elidedText(title, Qt.ElideRight, available_width))
        self.environment_picker.setToolTip(tooltip)
        self.environment_meta.setText(identity)
        self.environment_meta.setVisible(bool(identity))
        self.environment_version.setText(version_caption)
        self.environment_version.setVisible(bool(version_caption))
        operations = self.__dict__.get("operations_page")
        if operations is not None:
            operations.sync_environment()
        signature = (entries, selected_key, self._environment_id, self._product_scope_target_id)
        if signature == self._environment_tab_signature:
            return
        self._environment_tab_signature = signature
        old = self.environment_picker.menu()
        menu = QMenu(self.environment_picker)
        self.environment_actions = {}
        self.environment_group_actions = {}
        for key, target_id, title in entries:
            entry = menu.addAction(title)
            entry.setToolTip(title)
            entry.setCheckable(True)
            entry.setChecked(active == (key, target_id, title) and not self._product_scope_target_id)
            entry.setData((target_id, key))
            entry.triggered.connect(lambda _checked=False, target=target_id, token=key:
                                    self._select_workbench_environment(target, group_key=token))
            self.environment_group_actions[key or target_id] = entry
            if target_id not in self.environment_actions or entry.isChecked():
                self.environment_actions[target_id] = entry
        if not entries:
            menu.addAction("登记环境", lambda: self._edit_environment(None))
        if self._environment_id or product_id:
            menu.addSeparator()
            menu.addAction("取消环境限定", self._clear_environment_scope)
        self.environment_picker.setMenu(menu)
        if old is not None:
            old.deleteLater()
        self._update_report_name_preview()

    def _update_global_run_chip(self):
        if not hasattr(self, "global_run_chip"):
            return
        from vstacklens.desktop.navigation_icons import RUNNING_ROLE
        active = self._inspection_is_running() or getattr(self, "worker", None) is not None
        self.nav.item(self.nav_rows["inspection_center"]).setData(RUNNING_ROLE, active)
        self.global_run_chip.setVisible(active)
        practice = self.__dict__.get("_bp_panel")
        if practice is not None:
            practice.update_controls()
        if self.__dict__.get("_bp_worker") is not None:
            from vstacklens.desktop.bestpractice_ui import BEST_PRACTICE
            caption = BEST_PRACTICE + "中"
        elif self.__dict__.get("_deep_worker") is not None:
            caption = "深度巡检中"
        else:
            from vstacklens.desktop.standard_progress import STAGES
            steps = self.__dict__.get("_nov_steps")
            phase = steps.phase if steps is not None else 0
            value = self._nov_run_progress.value() if getattr(self, "_nov_progress_seen", False) else (
                self.progress_bar.value() if hasattr(self, "progress_bar") else 0)
            caption = f"巡检中 {max(0, value)}% · {STAGES[phase]}"
        self.global_run_chip.setText(caption)
        self.global_run_chip.setToolTip(caption + "，点击返回巡检")
        if "_v5_recent" in self.__dict__:
            self._v5_sync_workspace()


    def _workbench_data_ready(self,result):
        self._home_cache_token = getattr(self, "_home_cache_token", 0) + 1
        self._home_data = result.home_view
        if self._workbench_sync_target and not self._inspection_is_running():
            self._select_inspection_environment(self._environment_id, group_key=self._environment_group_key)
        self._workbench_sync_target = False
        self._keep_inspection_target = False
        self._sync_environment_tabs()
        self._update_global_run_chip()
        self._home_render_scope = self._workbench_request_scope(self._db_path().resolve())
        self._render_home_view(result.home_view)
        if self.__dict__.get("_pending_product_route") and self._active_module == "asset_center":
            self._finish_product_route()
        if hasattr(self, "_nov_inspection_data_ready"):
            self._nov_inspection_data_ready(result)
        if hasattr(self, "_nov_history_refresh"):
            self._nov_history_refresh(result)
            self._nov_history_stack.show()
        if hasattr(self, "_deep_refresh"):
            self._deep_refresh(result)

    def _render_home_view(self, model):
        from vstacklens.application.home_cache import home_payload

        if hasattr(self, "home_page"):
            payload = home_payload(model)
            if self.home_page.model != payload or self.home_page.loading.isVisible():
                self.home_page.set_model(payload)
            self.home_page.apply_band(self._ui_band)

    def _restore_home_cache(self):
        from vstacklens.application.home_cache import load_home_cache
        from vstacklens.desktop.november_reads import start_read

        scope = self._workbench_request_scope(self._db_path().resolve())
        db, environment_id = scope[:2]
        key = scope[3] if len(scope) > 3 else None
        previous_scope = getattr(self, "_home_render_scope", None)
        if previous_scope == scope and self.home_page.model.get("has_data"):
            return
        self._home_render_scope = scope
        self._home_cache_token = getattr(self, "_home_cache_token", 0) + 1
        token = self._home_cache_token
        environment = next(
            (item for item in self._environment_archives if item.environment_id == self._environment_id), None
        )
        self.home_page.set_loading(environment.name if environment else "环境概览")

        def ready(model):
            current_scope = self._workbench_request_scope(self._db_path().resolve())
            if self._batch_closing or token != self._home_cache_token or current_scope != scope:
                return
            if model is not None:
                # Only the home consumes this cache. Other pages await the reader.
                self.home_page.set_model(model)
                self.home_page.apply_band(self._ui_band)

        def read():
            return None if scope[2] else load_home_cache(db, environment_id, group_key=key)

        if self.__dict__.get("_retired_group_scope") is not None:
            return
        start_read(self, read, ready, lambda _message: None)

    def _apply_page_band(self, band):
        if hasattr(self, 'home_page'):self.home_page.apply_band(band)
        if hasattr(self,'_nov_list_band'):self._nov_list_band(band)
        if hasattr(self,'_nov_asset_page'):self._modern_asset_columns()
        if hasattr(self,'_nov_special_band'):self._nov_special_band(band)
        if hasattr(self,'_nov_inspection_band'):self._nov_inspection_band(band)
        if hasattr(self,'_deep_columns'):
            from PySide6.QtWidgets import QBoxLayout
            self._deep_columns.setDirection(QBoxLayout.TopToBottom if band in {'narrow','very_narrow','tiny'} else QBoxLayout.LeftToRight)
