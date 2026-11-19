from pathlib import Path

import pytest

from vstacklens.application.inspection_service import InspectionService
from vstacklens.application.integrated_inspection import IntegratedInspectionService, IntegratedInspectionRequest
from vstacklens.products.model import SessionCredential, TargetRef


def test_vcenter_child_gets_its_own_frozen_scope_title(tmp_path):
    db = tmp_path / "test.db"
    service = InspectionService(config_path=tmp_path / "config.json", upgrade_compat_service=object())
    identifier = service.save_environment_archive(db, name="主环境", address="192.0.2.111", customer_name="离线客户")
    target = TargetRef(identifier, "vcenter", "unused", "unused", "主环境", "192.0.2.111", customer_name="离线客户")
    request = IntegratedInspectionRequest(db, tmp_path / "reports", [target], {})
    request.report_title = request.document_title = "离线客户虚拟化巡检-主环境（含NSX、AVI）-20261112-1000"
    observed = {}

    class Captured(Exception):
        pass

    class Legacy:
        def run_vcenter_inspection(self, cfg, **options):
            observed.update(config=cfg, options=options)
            raise Captured()

    with pytest.raises(Captured):
        IntegratedInspectionService(legacy_service=Legacy())._collect_vcenter(
            target, SessionCredential("offline-user", "offline-private"), request,
            tmp_path / "reports" / "parent", "owner", lambda: False, None, (),
        )
    cfg, options = observed["config"], observed["options"]
    assert cfg.environment_id == identifier and cfg.customer_name == "离线客户"
    assert cfg.report_title == options["frozen_report_title"] == options["frozen_document_title"]
    assert "主环境" in cfg.report_title and "离线客户" in cfg.report_title
    assert all(product not in cfg.report_title for product in ("NSX", "AVI", "综合"))
    assert request.document_title == "离线客户虚拟化巡检-主环境（含NSX、AVI）-20261112-1000"
    assert options["persist_config"] is False
