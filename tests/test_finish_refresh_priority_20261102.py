import threading
from vstacklens.desktop.refresh_priority import prioritize_gui_theme,wait_for_theme


def test_local_read_waits_for_theme_then_resumes():
    entered,finished=threading.Event(),threading.Event()
    def read():
        entered.set();wait_for_theme(lambda:False);finished.set()
    with prioritize_gui_theme():
        worker=threading.Thread(target=read);worker.start()
        assert entered.wait(1) and not finished.wait(.03)
    assert finished.wait(1);worker.join(1);assert not worker.is_alive()


def test_cancel_can_leave_a_theme_wait_without_forced_termination():
    cancelled,finished=threading.Event(),threading.Event()
    def read():wait_for_theme(cancelled.is_set);finished.set()
    with prioritize_gui_theme():
        worker=threading.Thread(target=read);worker.start();cancelled.set()
        assert finished.wait(1)
    worker.join(1);assert not worker.is_alive()
