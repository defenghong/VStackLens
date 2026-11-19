import threading

from vstacklens.deep.collection_concurrency import VCenterLimiter, bounded_map
from vstacklens.deep.resource_monitor import LatchedResourceGuard


def test_bounded_parallel_work_matches_serial_content_and_obeys_limit():
    lock, barrier = threading.Lock(), threading.Barrier(2)
    state = {"active": 0, "peak": 0}
    def worker(item):
        with lock:
            state["active"] += 1
            state["peak"] = max(state["peak"], state["active"])
        barrier.wait(timeout=2)
        with lock:
            state["active"] -= 1
        return (item, item * 2)
    parallel, waiting = bounded_map(list(range(6)), worker, limit=2)
    assert not waiting and all(error is None for _, _, error in parallel)
    assert state["peak"] == 2
    assert sorted(value for _, value, _ in parallel) == [(i, i * 2) for i in range(6)]


def test_stopping_keeps_completed_work_and_does_not_start_waiting_hosts():
    cancelled = threading.Event()
    def worker(item):
        cancelled.set()
        return item
    done, waiting = bounded_map([1, 2, 3], worker, limit=1,
                                stop=lambda: "cancelled" if cancelled.is_set() else None)
    assert [value for _, value, _ in done] == [1]
    assert waiting == [2, 3]


def test_vcenter_reduces_after_three_errors_or_one_slow_response():
    clock = {"now": 0}
    limiter = VCenterLimiter(4, clock=lambda: clock["now"])
    for _ in range(3):
        try:
            limiter.call(lambda: (_ for _ in ()).throw(RuntimeError("fixture")))
        except RuntimeError:
            pass
    assert limiter.limit == 2
    limiter.call(lambda: clock.update(now=6))
    assert limiter.limit == 1
    assert [item["reason"] for item in limiter.changes] == ["连续三次请求失败", "单次响应达到五秒"]
    for _ in range(8):
        limiter.call(lambda: None)
    assert limiter.limit == 2


def test_resource_stop_remains_latched_for_parallel_tasks():
    calls = []
    guard = LatchedResourceGuard(lambda: calls.append(1) or "memory_limit_exceeded")
    done, _ = bounded_map([1, 2, 3, 4], lambda item: guard(), limit=4)
    assert {result for _, result, _ in done} == {"memory_limit_exceeded"}
    assert len(calls) == 1
