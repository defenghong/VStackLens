"""Give synchronous theme changes priority over local view reads only."""
from contextlib import contextmanager
import threading

_ready=threading.Event();_ready.set()
_lock=threading.Lock()
_depth=0


@contextmanager
def prioritize_gui_theme():
    global _depth
    with _lock:
        _depth+=1;_ready.clear()
    try:
        yield
    finally:
        with _lock:
            _depth-=1
            if not _depth:_ready.set()


def wait_for_theme(cancelled):
    while not _ready.wait(.02):
        if cancelled():return
