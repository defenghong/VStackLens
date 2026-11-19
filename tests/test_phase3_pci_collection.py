from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType
from types import SimpleNamespace as NS

import pytest

from vstacklens.collection.collection_plan import CollectionPlan
from vstacklens.collection.pci_collector import (
    PyVmomiPciCollector,
    SupportBundlePciCollector,
    classify_pci_device,
    classify_storage_lun,
    describe_pci_collection_capabilities,
    normalize_pci_address,
    normalize_pci_id,
    parse_firmware,
    parse_nic_firmware_version,
)
from vstacklens.core.context import RunContext
from vstacklens.inventory.normalizer import InventoryNormalizer
from vstacklens.rules.executor import RuleExecutor
from vstacklens.rules.rulepack_loader import RulePackLoader
from vstacklens.rules.schema_validator import SchemaValidator


def _context(tmp_path: Path) -> RunContext:
    return RunContext(run_id="r1", customer_id="c1", site_id="s1", vcenter_id="v1", db_path=tmp_path / "x.db")


def test_signed_pci_ids_are_four_digit_lowercase_hex() -> None:
    assert normalize_pci_id(0x123) == "0123"
    assert normalize_pci_id(0x8086 - 0x10000) == "8086"
    assert normalize_pci_id(-1) == "ffff"


def test_real_pci_addresses_preserve_function_and_accept_description_forms() -> None:
    assert normalize_pci_address("0000:18:00.0") != normalize_pci_address("0000:18:00.1")
    assert normalize_pci_address("0000:00:11.4") != normalize_pci_address("0000:00:1f.2")
    assert normalize_pci_address("03:00.0") == normalize_pci_address("0000:03:00.0")
    assert normalize_pci_address("AHCI SATA Controller (0000:03:00.0)") == "0000:03:00.0"
    assert normalize_pci_address(None) is None
    assert normalize_pci_address("not-a-pci-address") is None


def test_real_firmware_probe_slice_retains_production_edge_cases() -> None:
    payload = json.loads((Path(__file__).parent / "fixtures" / "firmware_probe_real_slice.json").read_text(encoding="utf-8"))
    devices = payload["devices"]
    hba = next(device for device in devices if device["driverName"] == "lsi_msgpt3")
    boss = next(device for device in devices if device["firmwareVersion"] == "00-0")
    assert (hba["vendorId"], hba["deviceId"], hba["subVendorId"], hba["subDeviceId"]) == (4096, 151, 4136, 8019)
    assert hba["firmwareVersion"].endswith("16.17.01.00")
    assert next(device["model"] for device in devices if device.get("firmwareVersion") == "DWF8").endswith(" ")
    assert boss["name"].startswith("t10.ATA_____DELLBOSS_VD")
    assert payload["summary"]["pciAssociationMatched"] == 24


@pytest.mark.parametrize(
    ("driver", "raw", "version", "candidate", "confidence"),
    [
        ("lsi_mr3", "25.5.3.0005", "25.5.3.0005", None, "certain"),
        ("lsi_msgpt3", "16.00.11.00 - Firmware Package Version: 16.17.01.00", "16.17.01.00", "16.17.01.00", "certain"),
        ("ntg3", "bc 1.31 ncsi 1.1.19.0", "bc 1.31 ncsi 1.1.19.0", None, "unknown"),
        ("ixgben", "0x80000d62, 18.8.9", "0x80000d62, 18.8.9", "18.8.9", "low"),
        ("igbn", "1.67.0:0x80000fb5:18.8.9", "1.67.0:0x80000fb5:18.8.9", "18.8.9", "low"),
        ("nmlx5_core", "14.24.1000", "14.24.1000", None, "certain"),
        (None, "DWF8", "DWF8", None, "unknown"),
        ("future_driver", "vendor-format", "vendor-format", None, "unknown"),
    ],
)
def test_firmware_parsers_preserve_real_values_and_confidence(driver, raw, version, candidate, confidence) -> None:
    parsed = parse_firmware(driver, raw)
    assert parsed["firmware_version"] == version
    assert parsed["firmware_raw"] == raw
    assert parsed["firmware_candidate"] == candidate
    assert parsed["firmware_confidence"] == confidence


def test_category_detection_covers_network_storage_and_unknown() -> None:
    assert classify_pci_device(NS(classId=0x0200)) == "nic"
    assert classify_pci_device(NS(classId=0x0108)) == "controller"
    assert classify_pci_device(NS(classId=0x0300)) is None


def test_storage_category_detection_covers_ssd_and_hdd() -> None:
    assert classify_storage_lun(NS(model="NVMe SSD", ssd=True)) == "ssd"
    assert classify_storage_lun(NS(model="SAS HDD", ssd=False)) == "hdd"


@pytest.mark.parametrize(
    ("value", "expected"),
    [("0x80000d62, 18.8.9", "18.8.9"), ("26.34.1002", "26.34.1002"), ("", None), (None, None), ("vendor-format", "vendor-format")],
)
def test_nic_firmware_parser_preserves_unknown_formats(value, expected) -> None:
    assert parse_nic_firmware_version(value) == expected


def test_capability_probe_is_explicit_about_sdk_gaps() -> None:
    report = {item["field"]: item for item in describe_pci_collection_capabilities()}
    assert report["PCI 四元组"]["direct_available"] == "是"
    assert report["driver_version"]["direct_available"] == "不确定"
    assert report["firmware_version"]["direct_available"] == "不确定"


def test_pyvmomi_host_devices_keep_incomplete_fields_and_normalize_ids() -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[NS(classId=0x0200, vendorId=-32634, deviceId=0x0097, subVendorId=0x1BD4, subDeviceId=0x000C, deviceName="X710")]),
        config=NS(storageDevice=NS(scsiLun=[NS(model="SSD-A", ssd=True)])),
    )
    records = PyVmomiPciCollector("vc", "u", "p")._host_devices(host, "2026-08-22T00:00:00+00:00")
    assert len(records) == 2
    nic = records[0]
    assert nic["category"] == "nic"
    assert (nic["vid"], nic["did"], nic["svid"], nic["ssid"]) == ("8086", "0097", "1bd4", "000c")
    assert nic["driver_version"] is None
    assert records[1]["category"] == "ssd"


def test_pyvmomi_uses_pnic_and_query_modules_for_versions() -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[
            NS(classId=0x0300, vendorId=0x1234, deviceId=0x0001, subVendorId=0x1234, subDeviceId=0x0001, deviceName="Display"),
            NS(id="0000:01:00.0", classId=0x0200, vendorId=0x8086, deviceId=0x1572, subVendorId=0x1BD4, subDeviceId=0x000C, deviceName="X710"),
        ]),
        config=NS(network=NS(pnic=[NS(pci="0000:01:00.0", driver="ixgben", driverVersion=None, firmwareVersion="0x80000d62, 18.8.9")]), storageDevice=NS(scsiLun=[], hostBusAdapter=[])),
        configManager=NS(kernelModuleSystem=NS(QueryModules=lambda: [NS(name="ixgben", version="1.7.1.44-1vmw.803")])),
    )
    record = PyVmomiPciCollector("vc", "u", "p")._host_devices(host, "now")[0]
    assert record["driver_name"] == "ixgben"
    assert record["driver_version"] == "1.7.1.44-1vmw.803"
    assert record["firmware_version"] == "18.8.9"


def test_pyvmomi_host_record_keeps_direct_esxi_product_version() -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[]),
        config=NS(product=NS(version="8.0.3", build="24022510"), storageDevice=NS(scsiLun=[], hostBusAdapter=[])),
    )
    collector = PyVmomiPciCollector("vc", "u", "p")

    collector._host_devices(host, "now")

    assert collector._host_records[0]["esxi_version"] == "8.0.3"
    assert collector._host_records[0]["esxi_build"] == "24022510"


def test_raid_logical_volume_is_excluded_with_warning_but_real_disk_kept() -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[]),
        config=NS(storageDevice=NS(
            scsiLun=[
                NS(model="PERC H330 Mini  ", vendor="DELL    ", deviceType="disk", ssd=False),
                NS(model="SAMSUNG MZILT1T6HAJQ0D3", vendor="SAMSUNG", deviceType="disk", ssd=True),
            ],
            hostBusAdapter=[NS(model="PERC H330 Mini", driver="lsi_mr3")],
        )),
        configManager=NS(kernelModuleSystem=NS(QueryModules=lambda: [NS(name="lsi_mr3", version="7.718.02.00")])),
    )
    collector = PyVmomiPciCollector("vc", "u", "p")
    records, warnings = collector._host_devices_with_warnings(host, "now")
    assert [record["model"] for record in records] == ["SAMSUNG MZILT1T6HAJQ0D3"]
    assert warnings[0]["status"] == "raid_logical_volume_excluded"


def test_storage_lun_uses_its_explicit_hba_association_not_list_position() -> None:
    lun = NS(key="lun-ssd", model="SAMSUNG MZILT1T6HAJQ0D3", vendor="SAMSUNG", deviceType="disk", ssd=True)
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[]),
        config=NS(storageDevice=NS(
            scsiLun=[lun],
            hostBusAdapter=[
                NS(key="adapter-ahci", model="AHCI", driver="vmw_ahci", scsiLun=[]),
                NS(key="adapter-sas", model="PERC H330", driver="lsi_mr3", scsiLun=[lun]),
            ],
        )),
        configManager=NS(kernelModuleSystem=NS(QueryModules=lambda: [NS(name="vmw_ahci", version="2.0.17"), NS(name="lsi_mr3", version="7.718.02.00")])),
    )

    records = PyVmomiPciCollector("vc", "u", "p")._host_devices(host, "now")

    disk = next(record for record in records if record["object_key"].endswith("lun:0"))
    assert disk["driver_name"] == "lsi_mr3"
    assert disk["driver_version"] == "7.718.02.00"


def test_boss_virtual_disk_is_excluded_but_real_models_with_padding_are_kept() -> None:
    host = NS(
        name="esxi-03",
        hardware=NS(pciDevice=[]),
        config=NS(storageDevice=NS(
            scsiLun=[
                NS(model="DELLBOSS VD     ", canonicalName="t10.ATA_____DELLBOSS_VD_____________________________7277c1db8746001000000000", revision="00-0", deviceType="disk", ssd=False),
                NS(model="MZILT1T6HAJQ0D3 ", revision="DWF8", deviceType="disk", ssd=True),
                NS(model="MK1001TRKB      ", revision="DCA8", deviceType="disk", ssd=False),
            ],
            hostBusAdapter=[],
        )),
    )
    records, warnings = PyVmomiPciCollector("vc", "u", "p")._host_devices_with_warnings(host, "now")
    assert [record["model"] for record in records] == ["MZILT1T6HAJQ0D3 ", "MK1001TRKB      "]
    assert any(item["status"] == "raid_logical_volume_excluded" for item in warnings)


def test_non_disk_expander_and_idrac_console_are_excluded_but_real_hdd_is_kept() -> None:
    host = NS(
        name="esxi-04",
        hardware=NS(pciDevice=[]),
        config=NS(storageDevice=NS(
            scsiLun=[
                NS(model="BP14G+EXP", vendor="DELL", deviceType="enclosure", ssd=False),
                NS(model="Console", vendor="DELL iDRAC", deviceType="cdrom", canonicalName="mpx.vmhba32:C0:T0:L0", ssd=False),
                NS(model="MK1001TRKB", vendor="SEAGATE", deviceType="disk", canonicalName="naa.5000", ssd=False),
            ],
            hostBusAdapter=[],
        )),
    )
    records, warnings = PyVmomiPciCollector("vc", "u", "p")._host_devices_with_warnings(host, "now")
    assert [record["model"] for record in records] == ["MK1001TRKB"]
    assert any(item["status"] == "non_disk_lun_excluded" and item["count"] == "2" for item in warnings)


def test_esxcli_unavailable_degrades_one_host_without_dropping_its_pci_object() -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[NS(id="0000:18:00.0", classId=0x0200, vendorId=-32634, deviceId=5475, subVendorId=4136, subDeviceId=8104, deviceName="X710")]),
        config=NS(network=NS(pnic=[]), storageDevice=NS(scsiLun=[], hostBusAdapter=[])),
    )

    def unavailable(_host):
        raise RuntimeError("Get-EsxCli failed")

    records, warnings = PyVmomiPciCollector("vc", "u", "p", esxcli_provider=unavailable)._host_devices_with_warnings(host, "now")
    assert len(records) == 1
    assert records[0]["firmware_version"] is None
    assert warnings == [{"host": "esxi-01", "status": "esxcli_unavailable"}]


def test_esxcli_keeps_ahci_and_unmatched_adapters_with_explicit_statuses() -> None:
    class Esxcli:
        def execute(self, command, arguments):
            values = {
                "storage.san.sas.list": [],
                "storage.san.fc.list": [],
                "storage.core.adapter.list": [
                    NS(HBAName="vmhba1", Description="AHCI SATA Controller (0000:00:11.4)", Driver="vmw_ahci"),
                    NS(HBAName="vmhba64", Description="iSCSI Software Adapter", Driver="iscsi_vmk"),
                    NS(HBAName="vmhba99", Description="Unmatched adapter (0000:99:00.0)", Driver="lsi_mr3"),
                ],
                "network.nic.list": [],
                "software.vib.list": [NS(Name="lsi-mr3", Version="7.718.02.00")],
            }
            return values[command]

    host = NS(
        name="esxi-01",
        config=NS(network=NS(pnic=[])),
    )
    pci_devices = [NS(id="0000:00:11.4")]
    records, warnings, _timings = PyVmomiPciCollector("vc", "u", "p", esxcli_provider=lambda _host: Esxcli())._esxcli_enrichment(host, pci_devices, {})
    assert records["0000:00:11.4"]["driver_name"] == "vmw_ahci"
    assert records["0000:00:11.4"]["firmware_version"] is None
    assert records["_unmatched"][0]["pci_association_status"] == "pci_address_unparsed"
    assert records["_unmatched"][1]["pci_association_status"] == "pci_not_found"
    assert records["_unmatched"][1]["driver_version"] == "7.718.02.00"
    assert {warning["status"] for warning in warnings} == {"pci_address_unparsed", "pci_not_found"}


def test_collector_attaches_real_vsan_context_and_drivetype_without_counting_boss() -> None:
    class Esxcli:
        def execute(self, command, arguments):
            return {
                "storage.san.sas.list": [], "storage.san.fc.list": [], "storage.core.adapter.list": [],
                "network.nic.list": [], "software.vib.list": [],
                "storage.core.device.list": [NS(Device="naa.vsan", Model="MZILT1T6HAJQ0D3", DriveType="physical", RAIDLevel="NA", NumberofPhysicalDrives=1), NS(Device="t10.boss", Model="DELLBOSS VD", DriveType="unknown", RAIDLevel="unknown", NumberofPhysicalDrives="unknown")],
                "vsan.storage.list": [NS(Device="naa.cache", IsSSD=True, IsCapacityTier=False), NS(Device="naa.vsan", IsSSD=True, IsCapacityTier=True)],
            }[command]

    host = NS(
        name="esxi-03", parent=NS(name="vSAN", configurationEx=NS(vsanConfigInfo=NS(Enabled=True, VsanEsaEnabled=False))),
        hardware=NS(systemInfo=NS(model="PowerEdge R740xd"), pciDevice=[NS(id="0000:3b:00.0", classId=0x0100, vendorId=4096, deviceId=151, subVendorId=4136, subDeviceId=8019, deviceName="HBA330")]),
        config=NS(network=NS(pnic=[]), storageDevice=NS(scsiLun=[NS(model="MZILT1T6HAJQ0D3", canonicalName="naa.vsan", revision="DWF8", ssd=True, deviceType="disk"), NS(model="DELLBOSS VD", canonicalName="t10.boss", revision="00-0", ssd=False, deviceType="disk")], hostBusAdapter=[])),
    )
    collector = PyVmomiPciCollector("vc", "u", "p", esxcli_provider=lambda _host: Esxcli())
    records, warnings = collector._host_devices_with_warnings(host, "now")
    assert records[0]["vsan_architecture"] == "osa"
    assert records[0]["vsan_disk_layout"] == "all_flash"
    assert records[0]["controller_mode"] == "pass_through"
    disk = next(record for record in records if record["model"] == "MZILT1T6HAJQ0D3")
    assert disk["drive_type"] == "physical"
    assert len(records) == 2
    assert any(warning["status"] == "raid_logical_volume_excluded" for warning in warnings)
    assert collector._host_records[0]["smbios_model"] == "PowerEdge R740xd"


def test_normalizer_omits_unknown_category_but_keeps_missing_versions() -> None:
    inventory = InventoryNormalizer().normalize_pci_records(
        [
            {"object_key": "a", "category": "nic", "model": "X710", "driver_name": "i40en", "driver_version": None, "firmware_version": None},
            {"object_key": "b", "category": "unknown", "driver_name": "x"},
        ],
        source="vcenter",
        collected_at="2026-08-22T00:00:00+00:00",
    )
    assert len(inventory.objects) == 1
    assert inventory.objects[0].object_type == "HostPciDevice"
    assert inventory.objects[0].properties["driver_version"] is None
    assert inventory.objects[0].properties["source"] == "vcenter"


def test_normalizer_expands_missing_contract_fields_to_none() -> None:
    inventory = InventoryNormalizer().normalize_pci_records([{"category": "nic"}], source="vcenter")
    properties = inventory.objects[0].properties
    assert all(properties[field] is None for field in ("driver_name", "driver_version", "firmware_version", "vid", "did", "svid", "ssid"))


def test_normalizer_preserves_phase_five_collection_metadata() -> None:
    inventory = InventoryNormalizer().normalize_pci_records(
        [{"category": "controller", "firmware_version": "16.17.01.00", "firmware_raw": "16.00.11.00 - Firmware Package Version: 16.17.01.00", "firmware_candidate": "16.17.01.00", "firmware_confidence": "certain", "pci_address": "0000:3b:00.0", "pci_association_status": "matched", "field_sources": ["storage.san.sas.list"]}],
        source="vcenter",
    )
    properties = inventory.objects[0].properties
    assert properties["pci_address"] == "0000:3b:00.0"
    assert properties["pci_association_status"] == "matched"
    assert properties["firmware_candidate"] == "16.17.01.00"
    assert properties["field_sources"] == ["storage.san.sas.list"]


def test_support_bundle_extracts_only_target_commands(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("commands/pci.txt", "VMware ESXi 8.0\n0000:01:00.0 8086:1572 class=0x0200\n")
        archive.writestr("var/log/large.log", "should not be extracted")
    result = SupportBundlePciCollector(bundle).collect(_context(tmp_path), CollectionPlan())
    assert result["extracted_files"] == ["commands/pci.txt"]
    assert result["objects"][0]["category"] == "nic"


@pytest.mark.parametrize("version", ["6.7", "7.0"])
def test_support_bundle_parses_tar_and_dispatches_known_versions(tmp_path: Path, version: str) -> None:
    bundle = tmp_path / "bundle.tgz"
    payload = f"Version: {version}\nnaa.6000: Samsung SSD 980\n".encode()
    with tarfile.open(bundle, "w:gz") as archive:
        info = tarfile.TarInfo("commands/storage.txt")
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    result = SupportBundlePciCollector(bundle).collect(_context(tmp_path), CollectionPlan())
    assert result["objects"][0]["object_key"].startswith(f"bundle:{version}:")
    assert result["objects"][0]["category"] == "ssd"


def test_support_bundle_unknown_format_degrades_without_throwing(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("commands/pci.txt", "future-esxi format without class data")
    result = SupportBundlePciCollector(bundle).collect(_context(tmp_path), CollectionPlan())
    assert result["collection_status"] == "collected"
    assert result["objects"] == []


def test_two_paths_normalize_to_same_contract_shape(tmp_path: Path) -> None:
    direct = [{"object_key": "host:nic:0", "object_name": "X710", "category": "nic", "vid": "8086", "did": "1572", "svid": "1bd4", "ssid": "000c", "driver_name": "i40en", "driver_version": None, "firmware_version": None}]
    bundle = [{**direct[0], "object_key": "bundle:nic:0"}]
    a = InventoryNormalizer().normalize_pci_records(direct, source="vcenter")
    b = InventoryNormalizer().normalize_pci_records(bundle, source="support_bundle")
    assert a.objects[0].object_type == b.objects[0].object_type == "HostPciDevice"
    assert set(a.objects[0].properties) == set(b.objects[0].properties)


def test_collector_connection_failure_is_degraded(monkeypatch, tmp_path: Path) -> None:
    pyvim = ModuleType("pyVim.connect")
    pyvim.SmartConnect = lambda **kwargs: (_ for _ in ()).throw(ConnectionError("offline"))
    pyvim.Disconnect = lambda *_: None
    monkeypatch.setitem(sys.modules, "pyVim.connect", pyvim)
    monkeypatch.setitem(sys.modules, "pyVim", ModuleType("pyVim"))
    pyvmomi = ModuleType("pyVmomi")
    pyvmomi.vim = NS(HostSystem=object)
    monkeypatch.setitem(sys.modules, "pyVmomi", pyvmomi)
    result = PyVmomiPciCollector("vc", "u", "p").collect(_context(tmp_path), CollectionPlan())
    assert result["collection_status"] == "degraded"
    assert result["objects"] == []


def test_single_host_failure_does_not_abort_other_hosts(monkeypatch, tmp_path: Path) -> None:
    collector = PyVmomiPciCollector("vc", "u", "p")
    good_host = NS(name="esxi-good")
    failed_host = NS(name="esxi-failed")
    content = NS()
    service_instance = NS(RetrieveContent=lambda: content)
    pyvim = ModuleType("pyVim.connect")
    pyvim.SmartConnect = lambda **kwargs: service_instance
    pyvim.Disconnect = lambda *_: None
    pyvmomi = ModuleType("pyVmomi")
    pyvmomi.vim = NS(HostSystem=object)
    monkeypatch.setitem(sys.modules, "pyVim.connect", pyvim)
    monkeypatch.setitem(sys.modules, "pyVim", ModuleType("pyVim"))
    monkeypatch.setitem(sys.modules, "pyVmomi", pyvmomi)
    monkeypatch.setattr(collector, "_collect_view", lambda *_: [good_host, failed_host])

    def host_devices(host, collected_at):
        if host is failed_host:
            raise RuntimeError("host offline")
        return [{"object_key": "esxi-good:pci:0", "category": "nic", "collected_at": collected_at}]

    monkeypatch.setattr(collector, "_host_devices", host_devices)
    result = collector.collect(_context(tmp_path), CollectionPlan())
    assert result["collection_status"] == "degraded"
    assert [item["object_key"] for item in result["objects"]] == ["esxi-good:pci:0"]
    assert result["collection_warnings"][0]["host"] == "esxi-failed"


def _hcl_rule(rule_id: str = "VSL-HCL-002"):
    rules = RulePackLoader().load_raw(Path("rulepacks/builtin-hcl-v1"))
    return next(SchemaValidator().validate_rule(raw) for raw in rules if raw["rule_id"] == rule_id)


def test_direct_path_reaches_phase_two_plugin(tmp_path: Path) -> None:
    host = NS(
        name="esxi-01",
        hardware=NS(pciDevice=[NS(classId="0200", vendorId=-32634, deviceId=0x1572, subVendorId=0x1BD4, subDeviceId=0x000C, deviceName="X710")]),
        config=NS(storageDevice=NS(scsiLun=[])),
    )
    records = PyVmomiPciCollector("vc", "u", "p")._host_devices(host, "2026-08-22T00:00:00+00:00")
    inventory = InventoryNormalizer().normalize_pci_records(records, source="vcenter")
    result = RuleExecutor(hcl_store=None).execute(_context(tmp_path), inventory, [_hcl_rule()])
    assert inventory.objects[0].object_type == "HostPciDevice"
    assert result[0]["result_status"] == "unavailable"


def test_bundle_path_reaches_phase_two_plugin(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr("commands/pci.txt", "VMware ESXi 8.0\n8086:1572 class=0x0200\n")
    collected = SupportBundlePciCollector(bundle).collect(_context(tmp_path), CollectionPlan())
    inventory = InventoryNormalizer().normalize_pci_records(collected["objects"], source="support_bundle", collected_at=collected["collected_at"])
    result = RuleExecutor(hcl_store=None).execute(_context(tmp_path), inventory, [_hcl_rule()])
    assert inventory.objects[0].properties["source"] == "support_bundle"
    assert result[0]["result_status"] == "unavailable"
