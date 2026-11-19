from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from vstacklens.db.connection import init_db
from vstacklens.hcl.freshness import assess_freshness
from vstacklens.hcl.matcher import HclMatcher, normalize_driver_version, normalize_firmware_version
from vstacklens.hcl.models import DataVersionMeta
from vstacklens.hcl.store import HclStore

FIXTURE = Path(__file__).parent / "fixtures" / "hcl_small.json"
QUAD = ("1000", "0097", "1bd4", "000c")


def make_store(tmp_path: Path) -> HclStore:
    db_path = tmp_path / "hcl.sqlite"
    init_db(db_path, force=True)
    conn = sqlite3.connect(db_path)
    payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
    store = HclStore(conn)
    store.ingest(payload, DataVersionMeta(source_url="fixture", downloaded_at="2026-08-20T00:00:00+00:00", checksum_sha256="abc", json_updated_time=payload["jsonUpdatedTime"], total_count=payload["totalCount"], supported_releases=payload["supportedReleases"]))
    return store


def test_unknown_device_is_independent_status(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(("1000", "0001", "1bd4", "000c"), "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00").status == "UNKNOWN_DEVICE"


def test_disk_model_not_matched_is_distinct_from_unknown_pci_device(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(None, "ESXi 8.0 U3", "diskdrv", "1.0", "1.0", model="UNMAPPED-PART", category="hdd")
    assert result.status == "MODEL_NOT_MATCHED"


def test_not_certified_release(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 9.0", "lsi_msgpt3", "17.00.13.00", "16.00.18.00").status == "NOT_CERTIFIED"


def test_driver_not_certified(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "unknown_driver", "1.0", "1").status == "DRIVER_NOT_CERTIFIED"


def test_driver_version_mismatch(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "lsi_msgpt3", "99.0", "16.00.18.00").status == "DRIVER_VERSION_UNLISTED"


def test_certified_when_any_firmware_pair_matches(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00-4vmw.910", "16.00.19.00").status == "CERTIFIED"


def test_firmware_mismatch(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00", "99.99").status == "FIRMWARE_MISMATCH"


def test_firmware_unknown_is_not_certified(tmp_path: Path) -> None:
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00", None).status == "FIRMWARE_UNKNOWN"


def test_driver_version_normalization() -> None:
    assert normalize_driver_version(" 17.00.13.00-4vmw.910 ") == "17.00.13.00"
    assert normalize_driver_version("17.00.13.00-4VMW.910") == "17.00.13.00"


def test_firmware_version_normalization(tmp_path: Path) -> None:
    assert normalize_firmware_version(" 16.00.19.00 ") == "16.00.19.00"
    assert HclMatcher(make_store(tmp_path)).match(QUAD, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00", " 16.00.19.00 ").status == "CERTIFIED"


def test_quadruple_leading_zeroes_are_preserved(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    rows = store.get_device(QUAD)
    assert len(rows) == 1
    assert tuple(rows[0][key] for key in ("vid", "did", "svid", "ssid")) == QUAD
    assert store.get_device(("1000", "0097", "1bd4", "0c")) == []
    assert store.get_device(("1000", "0097", "1bd4", "12")) == []
    assert store.get_device(("1000", "0097", "1bd4", "c")) == []


def test_reserved_non_dict_release_key_is_skipped(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    rows = store.release_rows(store.get_device(QUAD)[0]["hcl_device_id"], "ESXi 8.0 U3")
    assert {row["driver_name"] for row in rows} == {"lsi_msgpt3"}


def test_supported_releases_are_read_from_payload(tmp_path: Path) -> None:
    assert make_store(tmp_path).supported_releases() == ["ESXi 8.0 U3", "ESXi 9.0"]


def test_empty_quadruple_hdd_is_identified_by_model(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("", "", "", ""), "ESXi 8.0 U3", "diskdrv", "1.0", "1.0", model="HDD-EMPTY", category="hdd")
    assert result.status == "CERTIFIED"


def test_empty_quadruple_ssd_is_identified_by_model(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("", "", "", ""), "ESXi 8.0 U3", "diskdrv", "1.0", "S1", model="SSD-EMPTY", category="ssd")
    assert result.status == "CERTIFIED"


def test_model_matching_is_case_and_punctuation_insensitive_directional(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    store.conn.execute("UPDATE hcl_devices SET model = ?, model_normalized = ? WHERE external_id = ?", ("Samsung SAS SSD PM1645 Series MZILT1T6HAJQ0D3 (1.6TB, 2.5-inch)", "samsungsasssdpm1645seriesmzilt1t6hajq0d316tb25inch", "4"))
    store.conn.commit()
    rows = store.get_device(model=" MZILT1T6HAJQ0D3 ", category="ssd")
    assert len(rows) == 1
    assert store.get_device(model="MZILT1T6HAJQ0D3 extra", category="ssd") == []


def test_empty_model_does_not_match_all_rows(tmp_path: Path) -> None:
    assert make_store(tmp_path).get_device(model="   ", category="ssd") == []


def test_conflicting_quadruple_is_ambiguous(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("1B96", "2751", "1B96", "2751"), "ESXi 8.0 U3", "diskdrv", "1.0", "A1", model="SSD-A", category="ssd")
    assert result.status == "AMBIGUOUS_DEVICE"


def test_disk_without_model_returns_identifier_missing(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("", "", "", ""), "ESXi 8.0 U3", "diskdrv", "1.0", "A1", category="ssd")
    assert result.status == "IDENTIFIER_MISSING"


def test_controller_without_complete_quadruple_returns_identifier_missing(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(None, "ESXi 8.0 U3", "lsi_msgpt3", "17.00.13.00", "16.00.18.00", model="3008IT", category="controller")
    assert result.status == "IDENTIFIER_MISSING"


def test_nic_without_quadruple_returns_identifier_missing(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("", "", "", ""), "ESXi 8.0 U3", "ixgben", "1.0", "1.0", category="nic")
    assert result.status == "IDENTIFIER_MISSING"


def test_same_model_with_different_certification_is_ambiguous(tmp_path: Path) -> None:
    result = HclMatcher(make_store(tmp_path)).match(("", "", "", ""), "ESXi 8.0 U3", "diskdrv", "1.0", "A1", model="SSD-A", category="ssd")
    assert result.status == "AMBIGUOUS_DEVICE"


def test_no_firmware_requirement_is_explicitly_certified(tmp_path: Path) -> None:
    store = make_store(tmp_path)
    conn = store.conn
    conn.execute("INSERT INTO hcl_device_releases (hcl_device_id, release, driver_name, driver_version, firmware_version, driver_spec_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", (store.get_device(QUAD)[0]["hcl_device_id"], "ESXi no-fw", "no-fw", "1.0", None, "{}", "now"))
    assert HclMatcher(store).match(QUAD, "ESXi no-fw", "no-fw", "1.0", None).status == "CERTIFIED_NO_FIRMWARE_REQUIREMENT"


def test_freshness_thresholds() -> None:
    now = datetime(2026, 8, 22, tzinfo=timezone.utc)
    assert assess_freshness(now - timedelta(days=60), now=now).status == "FRESH"
    assert assess_freshness(now - timedelta(days=61), now=now).status == "WARNING"
    assert assess_freshness(now - timedelta(days=91), now=now).status == "CRITICAL"
