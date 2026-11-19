from dataclasses import replace

import pytest

from vstacklens.application.environment_archive import save_archive
from vstacklens.products import store


def test_new_product_belongs_to_exact_parent_and_runtime_username_is_never_saved(tmp_path):
    db = tmp_path / "local.db"
    store.ensure_product_schema(db)
    a = save_archive(db, name="甲", address="a.invalid", customer_name="同客户", site_name="同站点")
    b = save_archive(db, name="乙", address="b.invalid", customer_name="同客户", site_name="同站点")
    product = store.save_target(
        db, product="nsx", name="附加节点", address="nsx.invalid", owner_vcenter_id=a,
        username="ephemeral-test-user", identity={"node_id": "trusted"},
    )
    targets = {item.target_id: item for item in store.list_targets(db)}
    item = targets[product]
    assert item.owner_vcenter_id == a and item.username == ""
    assert item.identity == {"node_id": "trusted"}
    assert (item.customer_id, item.site_id) == (targets[a].customer_id, targets[a].site_id)
    with pytest.raises(ValueError, match="不属于"):
        store.create_run(db, "wrong-parent", [targets[b], item], "wrong")
    with pytest.raises(ValueError, match="已变化"):
        store.create_run(db, "forged", [targets[b], replace(item, owner_vcenter_id=b)], "wrong")
    store.save_target(
        db, target_id=product, product="nsx", name="重命名", address=item.address,
        customer_id=item.customer_id, customer_name=item.customer_name, site_name=item.site_name,
        identity={"node_id": "updated"}, username="ephemeral-test-user",
    )
    latest = next(t for t in store.list_targets(db) if t.target_id == product)
    assert latest.owner_vcenter_id == a and latest.identity == {"node_id": "updated"}
    with store._read(db) as conn:
        assert "ephemeral-test-user" not in "\\n".join(conn.iterdump())


def test_integrated_display_name_is_frozen_without_changing_archive_ownership(tmp_path):
    db = tmp_path / "local.db"
    store.ensure_product_schema(db)
    env = save_archive(db, name="生产", address="vc.invalid", customer_name="档案归属")
    product = store.save_target(db, product="avi", name="控制器", address="avi.invalid", owner_vcenter_id=env)
    targets = {item.target_id: item for item in store.list_targets(db)}
    owner = targets[env].customer_id
    supplied = [replace(targets[env], customer_name="伪造"), replace(targets[product], customer_name="伪造")]
    _, first_title = store.create_report_run(db, "before", supplied, "", "客户A")
    _, second_title = store.create_report_run(db, "after", supplied, "", "")
    assert first_title.startswith("客户A虚拟化巡检-生产（含AVI）-")
    assert second_title.startswith("虚拟化巡检报告-生产（含AVI）-")
    assert store.saved_document_title(db, "before") == first_title
    assert store.saved_document_title(db, "after") == second_title
    for run_id, display in (("before", "客户A"), ("after", "")):
        saved = store.load_run(db, run_id)
        assert {t["customer_id"] for t in saved["targets"]} == {owner}
        assert {t["customer_name"] for t in saved["targets"]} == {display}
    assert {t.customer_name for t in store.list_targets(db)} == {"档案归属"}
    assert {t.target_id for t in store.list_targets(db, product="vcenter")} == {env}
