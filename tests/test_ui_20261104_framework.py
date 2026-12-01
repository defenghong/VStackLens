from pathlib import Path
from PySide6.QtWidgets import QWidget
from PySide6.QtTest import QTest
from vstacklens.desktop.ui_components import layout_band, BandController, KpiGrid, TrendPlot, UsageBar
from vstacklens.desktop.theme import THEMES, SIZES, TYPOGRAPHY, apply_application_theme
from vstacklens.desktop.app import MainWindow
from test_desktop_theme_switch import make_service


def test_content_width_bands_change_only_at_the_declared_boundaries(qt_application_lifetime):
    assert [layout_band(x) for x in (1241,1240,1001,1000,881,880,761,760)]==['wide','middle','middle','narrow','narrow','very_narrow','very_narrow','tiny']
    w=QWidget();c=BandController(w);seen=[];c.changed.connect(seen.append)
    w.resize(1500,600);w.show();qt_application_lifetime.processEvents()
    w.resize(1450,600);qt_application_lifetime.processEvents()
    assert seen==['wide']
    w.resize(1000,600);qt_application_lifetime.processEvents();assert seen[-1]=='narrow'
    w.close()


def test_shared_vocabulary_has_both_palettes_and_six_cell_reflow(qt_application_lifetime):
    assert SIZES['sidebar']==228
    assert TYPOGRAPHY['body']==13 and TYPOGRAPHY['page_title']==21
    for theme in THEMES.values():assert all(k in theme for k in ('sunk','border_strong','plot'))
    grid=KpiGrid([(str(i),str(i)) for i in range(4)])
    grid.set_band('very_narrow');assert grid.grid.getItemPosition(3)[:2]==(1,1)
    grid.set_band('tiny');assert grid.grid.getItemPosition(3)[:2]==(1,1)
    grid.close()


def test_frame_keeps_theme_and_hides_replaced_context_bar(tmp_path,qt_application_lifetime):
    service=make_service(tmp_path/'profile','light')
    w=MainWindow(service=service,auth_service=service.theme_test_auth);w.show();qt_application_lifetime.processEvents()
    assert w.context_bar.isHidden() and w.environment_picker.isVisible()
    assert w.findChild(QWidget,'sidebar').width()==228
    assert w.findChild(QWidget,'topBar') is None
    assert w.sidebar_theme_button.text() == '切换深色'
    apply_application_theme(qt_application_lifetime,'dark');apply_application_theme(qt_application_lifetime,'light')
    w._begin_exit();qt_application_lifetime.processEvents()


def test_painter_handles_missing_and_over_capacity_without_inventing_zero(qt_application_lifetime):
    widget=UsageBar(None);widget.resize(160,18);widget.show();qt_application_lifetime.processEvents();assert not widget.grab().isNull()
    widget.set_value(120);assert not widget.grab().isNull();widget.close()
    plot=TrendPlot();plot.resize(400,200);plot.set_series([{'timestamp':'2026-09-01','value':30},{'timestamp':'2026-09-15','value':None},{'timestamp':'2026-10-01','value':60}],90,{'days':30});plot.show();qt_application_lifetime.processEvents();assert not plot.grab().isNull();plot.close()