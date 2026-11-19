from bisect import bisect_left, bisect_right
from collections import Counter
from datetime import UTC, datetime, timedelta
from io import BytesIO
from types import SimpleNamespace as NS

import pytest
from pyVmomi import SoapAdapter, vim

from vstacklens.collection import tls_policy
from vstacklens.deep.event_collection import collect_filtered_events, raw_event_records
from vstacklens.deep.event_rules import event_type_filters, event_types, matches_event
from vstacklens.deep.history_records import CompactEvent, CompactTask
from vstacklens.deep.interfaces import DeepCollectionPolicy
from vstacklens.deep.pyvmomi_types import register_reference_types
from vstacklens.deep.task_collection import collect_tasks


class SoapHistory:
    """Time-filtered fake SOAP server with the installed pyVmomi decoder."""

    def __init__(self, *, task=False, total=45, unknown=(), library_every=1, sticky_latest=False, reference_type="ContentLibrary"):
        self.task = task
        self.unknown = set(unknown)
        self.library_every = library_every
        self.sticky_latest = sticky_latest
        self.reference_type = reference_type
        end = datetime.now(UTC) - timedelta(minutes=3)
        self.times = [end - timedelta(seconds=(total - 1 - i) * 80) for i in range(total)]
        self.calls = Counter()
        self.stub = SoapAdapter.SoapStubAdapter(
            host="fixture.invalid", port=443, sslContext=tls_policy.create_ssl_context(),
        )

    def create(self, spec):
        self.calls["create"] += 1
        first = bisect_left(self.times, spec.time.beginTime)
        last = bisect_right(self.times, spec.time.endTime)
        return SoapCursor(self, first, last)

    def decode(self, positions):
        items = []
        for index in positions:
            key = f"task-{index}" if self.task else str(index)
            timestamp = self.times[index].isoformat()
            ref = f'<entity type="{self.reference_type}">fixture-library</entity>' if index % self.library_every == 0 else ""
            bad = ' xsi:type="UndecodableFixtureTaskInfo"' if index in self.unknown else ""
            if self.task:
                items.append(f"<returnval{bad}><key>{key}</key><startTime>{timestamp}</startTime>{ref}</returnval>")
            else:
                items.append(
                    f'<returnval xsi:type="TaskEvent"><key>{key}</key><createdTime>{timestamp}</createdTime>'
                    '<host><name>fixture-host</name><host type="HostSystem">host-42</host></host>'
                    f'<info{bad}><key>task-{key}</key>{ref}</info></returnval>'
                )
        response = "ReadPreviousTasksResponse" if self.task else "ReadPreviousEventsResponse"
        xml = (
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"'
            ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
            f'<soapenv:Body><{response} xmlns="urn:vim25">' + "".join(items)
            + f'</{response}></soapenv:Body></soapenv:Envelope>'
        ).encode()
        result_type = vim.TaskInfo.Array if self.task else vim.event.Event.Array
        return SoapAdapter.SoapResponseDeserializer(self.stub).Deserialize(BytesIO(xml), result_type)


class SoapCursor:
    def __init__(self, history, first, last):
        self.history = history
        self.first, self.last = first, last
        self.latest_size, self.position = 1000, first

    @property
    def latestPage(self):
        self.history.calls["latest"] += 1
        return self.history.decode(range(max(self.first, self.last - self.latest_size), self.last))

    def SetCollectorPageSize(self, count):
        self.history.calls["size"] += 1
        if not self.history.sticky_latest:
            self.latest_size = count

    def ResetCollector(self):
        self.history.calls["reset"] += 1
        self.position = max(self.first, self.last - self.latest_size)

    def ReadPrevious(self, count):
        self.history.calls["previous"] += 1
        end = self.position
        self.position = max(self.first, end - count)
        # The server moves BEFORE pyVmomi decodes its response.
        return self.history.decode(range(self.position, end))

    def ReadNext(self, count):
        self.history.calls["next"] += 1
        start = self.position
        self.position = min(self.last, start + count)
        return self.history.decode(range(start, self.position))

    def DestroyCollector(self):
        self.history.calls["destroy"] += 1


def read_events(history):
    return collect_filtered_events(
        NS(CreateCollectorForEvents=history.create), DeepCollectionPolicy(), lambda: False, None,
        lambda exc, source: {"error_type": type(exc).__name__},
    )


def test_large_history_keeps_decodable_events_without_cursor_replay():
    # ContentLibrary would fail every ~500 events in the original SDK. A
    # different, genuinely unreadable entry exercises time-filtered recovery.
    bad = 17_321
    history = SoapHistory(total=30_000, unknown=[bad], library_every=503)
    events, meta = read_events(history)
    assert [event.key for event in events] == [i for i in reversed(range(30_000)) if i != bad]
    assert all(isinstance(event, CompactEvent) for event in events)
    assert "taskevent" in event_types(events[0])
    assert not matches_event("COMPUTE-DEEP-001", events[0])
    assert raw_event_records(events[:1], 1)[0]["objects"] == [
        {"type": "HostSystem", "id": "moid:host-42", "name": "fixture-host"},
    ]
    assert meta["history_recovery"] == "time_slices"
    assert meta["skipped_count"] == 1 and meta["skipped_error_types"] == {"KeyError": 1}
    assert meta["degraded"] and meta["skipped_count_exact"]
    assert len(meta["unreadable_windows"]) == 1
    window = meta["unreadable_windows"][0]
    assert window["missing_name"] == "UndecodableFixtureTaskInfo"
    assert meta["unknown_decode_names"]["UndecodableFixtureTaskInfo"] > 0
    assert datetime.fromisoformat(window["start"]) <= history.times[bad] <= datetime.fromisoformat(window["end"])
    assert sum(history.calls.values()) < 400
    assert history.calls["destroy"] == history.calls["create"]


def test_task_content_library_reference_uses_same_sdk_definition():
    history = SoapHistory(task=True)
    rows, meta = collect_tasks(
        NS(CreateCollectorForTasks=history.create), days=30, limit=1000, stop=lambda: None,
    )
    assert {task.key for task in rows} == {f"task-{i}" for i in range(45)}
    assert all(isinstance(task, CompactTask) for task in rows)
    assert meta["skipped_count"] == meta["decode_page_failures"] == 0
    assert meta["retention"] == "task_history" and history.calls["destroy"] == 1


def test_new_reference_type_does_not_requery_pages_across_thirty_days():
    name = "FixturePreviouslyUnknownManagedResource"
    history = SoapHistory(total=30_000, library_every=503, reference_type=name)
    with pytest.raises(KeyError, match=name):
        history.decode(range(1))
    events, meta = read_events(history)
    assert [event.key for event in events] == list(reversed(range(30_000)))
    assert meta["unknown_decode_names"] == {name: 1}
    assert meta["registered_reference_types"] == [name]
    assert meta["skipped_count"] == meta["decode_page_failures"] == 0
    assert meta["window_queries"] == 1 and sum(history.calls.values()) <= 40


def test_task_history_recovers_a_new_reference_in_the_same_response():
    name = "FixtureUnknownTaskLinkedResource"
    history = SoapHistory(task=True, reference_type=name, library_every=5)
    rows, meta = collect_tasks(
        NS(CreateCollectorForTasks=history.create), days=30, limit=1000, stop=lambda: None,
    )
    assert len(rows) == 45 and meta["registered_reference_types"] == [name]
    assert meta["decode_page_failures"] == 0 and meta["window_queries"] == 1


def test_failed_latest_view_does_not_omit_latest_thousand_events():
    bad = 1_051
    history = SoapHistory(total=1_400, unknown=[bad], library_every=11, sticky_latest=True)
    register_reference_types()
    # Reproduce the old failure when a resize does not rebuild the view.
    old_cursor = SoapCursor(history, 0, len(history.times))
    with pytest.raises(KeyError):
        _ = old_cursor.latestPage
    old_cursor.SetCollectorPageSize(1)
    with pytest.raises(KeyError):
        _ = old_cursor.latestPage
    old_cursor.ResetCollector()
    assert max(event.key for event in old_cursor.ReadPrevious(1000)) == 399

    events, meta = read_events(history)
    assert [event.key for event in events] == [i for i in reversed(range(1_400)) if i != bad]
    assert meta["latest_page_decode_error"] == "KeyError"
    assert meta["actual_end"] == history.times[-1].isoformat().replace("+00:00", "Z")
    assert meta["skipped_count"] == 1


def test_task_decode_failure_preserves_readable_tasks_with_same_timestamp():
    history = SoapHistory(task=True, unknown=[13])
    history.times[14] = history.times[13]
    rows, meta = collect_tasks(
        NS(CreateCollectorForTasks=history.create), days=30, limit=1000, stop=lambda: None,
    )
    assert {task.key for task in rows} == {f"task-{i}" for i in range(45) if i != 13}
    assert meta["latest_page_decode_error"] == "KeyError" and meta["skipped_count"] == 1


def test_event_filter_class_names_are_wsdl_names():
    manager = NS(description=NS(eventInfo=[NS(key=vim.event.DrsExitStandbyModeFailedEvent)]))
    result = event_type_filters(manager)
    assert "DrsExitStandbyModeFailedEvent" in result
    assert all("<class" not in name for name in result)


def test_task_history_unsupported_falls_back_with_explicit_reason():
    rows, meta = collect_tasks(NS(recentTask=[NS(info=NS(state="success"))]),
                               days=30, limit=1000, stop=lambda: None)
    assert len(rows) == 1 and meta["retention"] == "recentTask"
    assert meta["retention_reason"] == "NotImplementedError" and meta["degraded"]


def test_log_correlation_retains_original_sdk_event_type_after_compaction():
    from vstacklens.deep.contracts import DeepEntity
    from vstacklens.deep.history_records import compact_event
    from vstacklens.deep.logs import correlate_log_records, normalize_powercli_logs

    timestamp = datetime(2026, 11, 6, tzinfo=UTC)
    event = vim.event.HostConnectionLostEvent(
        key=1, createdTime=timestamp, fullFormattedMessage="vmnic4 link down",
        host=vim.event.HostEventArgument(name="fixture-host", host=vim.HostSystem("host-42")),
    )
    records = normalize_powercli_logs(
        dataset_id="fixture", entity=DeepEntity(type="HostSystem", stable_id="host-42"),
        collected_at=timestamp.isoformat(), payloads=[{
            "key": "vmkernel", "status": "ok", "lines": ["2026-11-06T00:00:00Z WARNING vmnic4 link down"],
        }],
    )
    correlate_log_records(records, [compact_event(event)])
    sample = records[0].metadata["related_event_samples"][0]
    assert sample["event_type"] == type(event).__name__


def test_failed_singleton_without_decoded_row_keeps_skip_count_unknown(monkeypatch):
    original = SoapCursor.ReadNext

    def failed_response(cursor, count):
        if cursor.first <= 3 < cursor.last:
            raise KeyError("fixture response envelope")
        return original(cursor, count)

    monkeypatch.setattr(SoapCursor, "ReadNext", failed_response)
    history = SoapHistory(total=1200, unknown=[3], library_every=503)
    events, meta = read_events(history)
    assert len(events) == 1199
    assert meta["skipped_count"] == 0 and not meta["skipped_count_exact"]
    assert meta["unreadable_windows"][0]["skipped_count"] is None
