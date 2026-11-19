"""Product views stay isolated even when a hidden connection completes."""
import threading
from pathlib import Path
from vstacklens.application import InspectionProgress
from test_desktop_async_refresh import desktop,dashboard,pump  # noqa: F401
from test_product_desktop import product_window,choose  # noqa: F401


def test_late_vcenter_connection_result_is_saved_without_overwriting_other_tabs(desktop,monkeypatch):
    create,release,app=desktop;release.set()
    window=create(lambda *_a,**_k:dashboard('global'))
    pump(app,lambda:window._data_refresh_worker is None and window._data_refresh_last is not None)
    started,finish=threading.Event(),threading.Event()
    class Collector:
        def __init__(self,*_a,**_k):pass
        def precheck(self):
            started.set();assert finish.wait(8)
    monkeypatch.setattr('vstacklens.collection.pyvmomi_collector.PyVmomiCollector',Collector)
    window.go_to_module('inspection_center');window.inspection_pages.setCurrentIndex(1)
    for product in ('nsx','avi'):window.product_scope_checks[product].setChecked(True)
    window.product_connection_tabs.setCurrentIndex(0)
    window.vcenter_input.setText('192.0.2.77');window.username_input.setText('test');window.password_input.setText('only-test')
    try:
        window._start_connection_test();pump(app,started.is_set)
        for index in (1,2):
            window.product_connection_tabs.setCurrentIndex(index)
            assert window.stage_label.text()=='等待开始'
            assert 'vCenter' not in window.status_label.text()
            assert '192.0.2.77' not in window.current_object_label.text()
            assert not window.result_summary.toPlainText()
        finish.set();pump(app,lambda:window._connection_test_worker is None)
        assert window.stage_label.text()=='等待开始' and not window.result_summary.toPlainText()
        window.product_connection_tabs.setCurrentIndex(0)
        assert window.stage_label.text()=='连接测试成功'
        assert '连接和登录成功' in window.status_label.text()
        assert '192.0.2.77' in window.current_object_label.text()
        window.product_connection_tabs.setCurrentIndex(1)
        window._inspection_progress(InspectionProgress(stage='collecting_nsx',message='NSX 管理状态读取',percent=25))
        window.product_connection_tabs.setCurrentIndex(2)
        window._inspection_progress(InspectionProgress(stage='collecting_avi',message='AVI Controller 读取',percent=40))
        window.product_connection_tabs.setCurrentIndex(1)
        assert window.stage_label.text()=='NSX 管理状态读取' and window.progress_bar.value()==25
        window.product_connection_tabs.setCurrentIndex(2)
        assert window.stage_label.text()=='AVI Controller 读取' and window.progress_bar.value()==40
        window.product_connection_tabs.setCurrentIndex(0)
        assert window.stage_label.text()=='连接测试成功' and window.progress_bar.value()==100
    finally:finish.set()


def test_target_line_only_names_current_product(product_window):
    window,_,ids=product_window
    window.go_to_module('inspection_center');window.inspection_pages.setCurrentIndex(1)
    for product,identifier in [('nsx',ids['a']),('avi',ids['avi'])]:
        window.product_scope_checks[product].setChecked(True);choose(window,product,identifier)
    window.vcenter_input.setText('192.0.2.77')
    for index,expected,absent in [(1,'192.0.2.110','192.0.2.109'),(2,'192.0.2.109','192.0.2.110')]:
        window.product_connection_tabs.setCurrentIndex(index)
        text=window.current_object_label.text()
        assert expected in text and absent not in text and '192.0.2.77' not in text


def test_desktop_source_has_no_uncollected_customer_wording():
    folder=Path(__file__).parents[1]/'src/vstacklens/desktop'
    assert not [str(p) for p in folder.rglob('*.py') if '未采集' in p.read_text(encoding='utf-8')]
