import os
import threading

import yaml

from vstacklens.application.caliber_cache import caliber_version
from vstacklens.reports.customer_caliber import yaml_rules
from vstacklens.rules.rulepack_loader import RulePackLoader
from test_desktop_async_refresh import desktop, dashboard, pump  # noqa: F401


def test_rule_digest_reads_bytes_without_yaml_and_detects_normal_edit(tmp_path,monkeypatch):
    directory = tmp_path/'rules'; directory.mkdir()
    file = directory/'one.yaml'; file.write_text('rule_id: A\n',encoding='utf-8')
    monkeypatch.setattr('vstacklens.resources.bundled_builtin_rulepack_path',lambda:tmp_path)
    monkeypatch.setattr(RulePackLoader,'load_raw',lambda *_: (_ for _ in ()).throw(AssertionError('digest parsed YAML')))
    before = caliber_version()
    stamp = file.stat()
    file.write_text('rule_id: B\n',encoding='utf-8')
    # Model an observable normal metadata revision, independent of Windows'
    # filesystem clock granularity during back-to-back tiny test writes.
    os.utime(file,ns=(stamp.st_atime_ns,stamp.st_mtime_ns+1_000_000_000))
    assert caliber_version() != before
    second = caliber_version()
    file.rename(directory/'two.yaml')
    assert caliber_version() != second


def test_c_safe_loader_matches_existing_safe_loader_for_all_bundled_rules():
    from vstacklens.resources import bundled_builtin_rulepack_path
    root = bundled_builtin_rulepack_path()
    expected = []
    for path in sorted((root/'rules').glob('*.yaml')):
        data = yaml.safe_load(path.read_text(encoding='utf-8')) or {}
        expected.extend(data['rules'] if isinstance(data,dict) and 'rules' in data else data if isinstance(data,list) else [data])
    products = yaml.safe_load((root / "lifecycle.yaml").read_text(encoding="utf-8"))["products"]
    for rule in expected:
        if rule["condition"].get("plugin_name") == "vsphere_lifecycle":
            product = "ESXi" if rule["object_type"] == "HostSystem" else "vCenter"
            rule.setdefault("parameters", {})["lifecycle_releases"] = {"default": products[product]}
    assert RulePackLoader().load_raw(root) == expected


def test_desktop_first_rule_parse_runs_on_refresh_thread(desktop,monkeypatch):
    create, release, app = desktop
    release.set()
    yaml_rules.cache_clear()
    calls = []
    original = RulePackLoader.load_raw
    def record(*args,**kwargs):
        calls.append(threading.get_ident())
        return original(*args,**kwargs)
    monkeypatch.setattr(RulePackLoader,'load_raw',record)
    window = create(lambda *_args,**_kwargs:dashboard('global'))
    pump(app,lambda:window._data_refresh_worker is None and window._data_refresh_last is not None)
    assert calls and all(ident != threading.get_ident() for ident in calls)


def test_temporary_gui_name_fallback_is_not_retained_after_background_warmup(qt_application_lifetime):
    from vstacklens.reports import customer_names
    yaml_rules.cache_clear();customer_names._resolved_rule_title.cache_clear()
    assert customer_names.customer_issue_name('VSL-CL-001')=='集群 HA 配置问题'
    assert yaml_rules.cache_info().currsize==0
    worker=threading.Thread(target=yaml_rules)
    worker.start();worker.join(5)
    assert not worker.is_alive()
    expected=yaml_rules()['VSL-CL-001']['report_fields']['title_zh']
    assert customer_names.customer_issue_name('VSL-CL-001')==expected
