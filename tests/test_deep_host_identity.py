from pathlib import Path
from types import SimpleNamespace as NS

from vstacklens.deep.analyzer import DeepAnalyzer
from vstacklens.deep.contracts import DeepDataset
from vstacklens.deep.identity import normalize_host_entities
from vstacklens.deep.pyvmomi_collector import PyVmomiDeepCollector


def test_collect_paths_use_one_host_type_and_id():
    collector = PyVmomiDeepCollector("fixture", "u", "p")
    host = NS(name="host-a")
    entities = [collector._entity(host, kind) for kind in ("HostSystem", "vim.HostSystem")]
    assert entities[0] == entities[1] and entities[0].type == "HostSystem"


def test_legacy_aliases_rewrite_references_but_preserve_real_source_locations():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    first = dataset.records[0].model_copy(deep=True)
    first.entity.type, first.entity.stable_id, first.entity.display_ref = "HostSystem", "derived:log-host", "192.0.2.1"
    second = first.model_copy(deep=True)
    second.entity.type, second.entity.stable_id = "vim.HostSystem", "derived:perf-host"
    second.metadata["host_id"] = "derived:perf-host"
    original_pointer = second.raw_pointer
    dataset.records = [first, second]
    dataset.raw_events = [{"objects": [{"type": "vim.HostSystem", "id": "derived:perf-host"}]}]
    result = normalize_host_entities(dataset)
    assert {record.entity.stable_id for record in result.records} == {"derived:log-host"}
    assert result.records[1].metadata["host_id"] == "derived:log-host"
    assert result.raw_events[0]["objects"][0]["id"] == "derived:log-host"
    assert result.records[1].raw_pointer == original_pointer
    assert result.records[1].metadata["original_entity"]["stable_id"] == "derived:perf-host"
    assert dataset.records[1].entity.stable_id == "derived:perf-host"
    assert result.manifest.entity_aliases == {"derived:perf-host": "derived:log-host"}


def test_equal_names_do_not_merge_conflicting_real_uuids():
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    first = dataset.records[0].model_copy(deep=True)
    first.entity.type, first.entity.display_ref, first.entity.stable_id = "HostSystem", "same-name", "uuid-a"
    second = first.model_copy(deep=True)
    second.entity.stable_id = "uuid-b"
    dataset.records = [first, second]
    assert not normalize_host_entities(dataset).manifest.entity_aliases
