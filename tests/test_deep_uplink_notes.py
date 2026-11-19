from test_deep_knowledge_rules import HOST, fixture_dataset, record
from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepEntity
from vstacklens.reports.deep_view import build_deep_view


def _source(dataset, host, *, mixed=False):
    switches = [
        {"key": "vSAN", "uplink_count": 1, "uplinks": ["vmnic4"], "services": ["vsan"]},
        {"key": "vSwitch0", "uplink_count": 1, "uplinks": ["vmnic0"], "services": ["management"]},
        {"key": "共享存储", "uplink_count": 1, "uplinks": ["vmnic5"], "services": []},
    ]
    for index, switch in enumerate(switches):
        switch["storage_binding_notes"] = [{"service": "NFS", "status": "unverified"}]
        if mixed and index:
            switch["storage_binding_notes"].append({"service": "iSCSI", "status": "unverified"})
    row = record(dataset, host, "config", {"single_or_zero_uplink_switches": switches}, rule="NET-DEEP-003")
    row.finding = True
    return row


def test_each_host_note_is_present_once_across_both_grade_cards_without_mutating_sources():
    dataset = fixture_dataset()
    other = DeepEntity(type="HostSystem", stable_id="other-host", display_ref="另一主机")
    dataset.records = [_source(dataset, host) for host in (HOST, other)]
    analysis = DeepAnalyzer().analyze(dataset)
    original_dataset, original_report = dataset.model_dump(), analysis.report.model_dump()
    view = build_deep_view(analysis, dataset)
    cards = [card for card in view["findings"] if card["key"] == "NET-DEEP-003"]
    assert {card["level"]: len(card["objects"]) for card in cards} == {"P2": 2, "P3": 4}
    rows = [row for card in cards for row in card["object_records"]]
    for host in (HOST, other):
        details = [detail for name, detail in rows if name.startswith(host.display_ref + " / ")]
        assert len(details) == 3 and sum("NFS 流量用途未能核实" in detail for detail in details) == 1
    assert dataset.model_dump() == original_dataset and analysis.report.model_dump() == original_report
    assert build_deep_view(analysis, dataset) == view


def test_new_unverified_service_on_later_row_is_still_disclosed():
    dataset = fixture_dataset()
    dataset.records = [_source(dataset, HOST, mixed=True)]
    cards = build_deep_view(DeepAnalyzer().analyze(dataset), dataset)["findings"]
    text = "\n".join(detail for card in cards for _, detail in card["object_records"])
    assert text.count("NFS 流量用途未能核实") == text.count("iSCSI 流量用途未能核实") == 1
