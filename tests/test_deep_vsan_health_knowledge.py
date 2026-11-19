from datetime import timedelta
from types import SimpleNamespace as NS

import pytest

from test_deep_knowledge_rules import CLUSTER, END, HOST, fixture_dataset, history_row
from vstacklens.deep.kb_analysis import evaluate_knowledge
from vstacklens.deep.kb_rules import load_knowledge_pack
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.deep.vsan_health import CachedVsanHealthCollector, health_records, request_health_locale


def test_vsan_health_reuses_cached_read_and_sets_only_the_session_locale():
    calls = []
    owner = NS(_track_objects=lambda _step, items: iter(items), _entity=lambda *_args: CLUSTER)
    applicable = NS(_moId="domain-c123", configurationEx=NS(vsanConfigInfo=NS(enabled=True)))
    non_vsan = NS(_moId="domain-c456", configurationEx=NS(vsanConfigInfo=NS(enabled=False)))
    manager = NS(SetLocale=lambda locale: calls.append(("locale", locale)))
    assert request_health_locale(owner, NS(sessionManager=manager), [non_vsan]) == "not_applicable"
    locale = request_health_locale(owner, NS(sessionManager=manager), [applicable])
    sdk = CachedVsanHealthCollector("fixture.invalid", "", "", locale=locale)
    stamp = END - timedelta(minutes=1)
    tests = [NS(testName="vSAN OBJECT HEALTH", testId="test-vsan-object", testHealth="red")]
    response = NS(timestamp=stamp, groups=[NS(groupTests=tests)])

    def read(**kwargs):
        calls.append(("cached", kwargs["fetchFromCache"]))
        assert kwargs["cluster"] is applicable
        return response

    assert sdk._query_vsan_health_summary(NS(VsanQueryVcClusterHealthSummary=read), applicable) is response
    dataset = fixture_dataset()
    dataset.records = health_records(
        owner, [applicable, non_vsan], {"knowledge_health_checks": sdk.health_checks}, dataset.dataset_id, END.isoformat(), lambda: None,
    )
    assert calls == [("locale", "en"), ("cached", True)]
    assert dataset.records[0].window.start == stamp.isoformat()
    assert dataset.records[0].value["checks"][0]["status"] == "red"
    assert dataset.records[1].value["status"] == "not_applicable"
    result = evaluate_knowledge(dataset, [])
    assert any(
        group["status"] == "standard_overlap"
        for row in result.diagnostics["rules"].values() for group in row.get("groups", [])
    )
    assert not result.findings


def test_vsan_health_does_not_run_an_uncached_check_if_only_that_api_is_available():
    sdk = CachedVsanHealthCollector("fixture.invalid", "", "")
    remote_calls = []

    def uncached_only(cluster):
        remote_calls.append(cluster)

    with pytest.raises(NotImplementedError, match="cached_vsan_health_unavailable"):
        sdk._query_vsan_health_summary(NS(QueryClusterHealthSummary=uncached_only), NS(_moId="domain-c123"))
    assert not remote_calls
    assert sdk.health_checks["domain-c123"]["status"] == "unavailable"


def test_vsan_vob_and_vcenter_aliases_count_same_disk_fault_once():
    dataset = fixture_dataset()
    pack = load_knowledge_pack()
    stamp = END - timedelta(hours=1)
    stream = LogStream(knowledge=pack, category="vobd")
    stream.feed(f"{stamp.isoformat()} [vob.vsan.lsom.diskunhealthy] vSAN device naa.abc", 5)
    dataset.records = [log_record(HOST, "vobd", dataset.dataset_id, END.isoformat(), stream.finish(), "fixture")]
    raw = [history_row(stamp + timedelta(seconds=3), "esx.problem.vob.vsan.lsom.diskunhealthy", "vSAN device naa.abc")]
    result = evaluate_knowledge(dataset, raw, pack)
    [group] = result.diagnostics["rules"]["KB-VSAN-001"]["groups"]
    assert group["metrics"]["count"] == 1 and group["priority"] == "P1"
