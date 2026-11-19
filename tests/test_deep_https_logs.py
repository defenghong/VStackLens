from io import BytesIO
from pathlib import Path
from types import SimpleNamespace as NS
from urllib.parse import urlsplit

import pytest

from vstacklens.deep.contracts import DeepDataset, DeepEntity
from vstacklens.deep.https_logs import LOG_PATHS, NoRedirect, read_https_log
from vstacklens.deep.log_stream import LogStream, log_record
from vstacklens.deep.log_signals import decode_log_signals


class FakeServer:
    def __init__(self): self.paths = []
    def open(self, request, timeout):
        self.paths.append(urlsplit(request.full_url).path)
        assert request.get_header("Authorization").startswith("Basic ")
        response = BytesIO(b"2026-11-05T00:00:00Z INFO ordinary\n")
        response.status = 200
        return response


def test_https_requests_only_three_literal_allowlisted_log_paths():
    server = FakeServer()
    for category in LOG_PATHS:
        result = read_https_log("192.0.2.1", 443, NS(username="fixture", password="fixture-private"), category, opener=server)
        assert result["read_complete"]
        assert "fixture-private" not in str(result)
    assert server.paths == ["/host/vobd.log", "/host/syslog.log", "/host/vmkwarning.log"]
    for forbidden in ("ssl_key", "esx.conf", "hosts", "shell.log", "auth.log", "vobd/../../ssl_key"):
        with pytest.raises(ValueError):
            read_https_log("192.0.2.1", 443, NS(username="fixture", password="secret"), forbidden, opener=server)
    assert len(server.paths) == 3
    assert NoRedirect().redirect_request(None, None, 302, "", {}, "https://192.0.2.1/host/ssl_key") is None


def test_vmkwarning_and_vmkernel_same_timestamp_and_content_are_counted_once():
    line = '2026-11-05T00:00:00Z WARNING NFS volume shared-volume performance has deteriorated to 60000 (us)'
    dataset = DeepDataset.from_json(Path(__file__).parent / "fixtures/deep_dataset_trend.json")
    dataset.manifest.created_at_utc = "2026-11-05T01:00:00Z"
    dataset.records = []
    entity = DeepEntity(type="HostSystem", stable_id="fixture-host")
    for category in ("vmkernel", "vmkwarning"):
        stream = LogStream()
        stream.feed(line, 10)
        payload = {**stream.finish(), "status": "ok", "read_complete": True}
        dataset.records.append(log_record(entity, category, dataset.dataset_id, dataset.manifest.created_at_utc,
                                           payload, "DirectESXi.HTTPS"))
    records, _ = decode_log_signals(dataset)
    storage = [record for record in records if record.metadata["rule_id"] == "STO-LOG-001"]
    assert len(storage) == 1 and storage[0].value["count"] == 1


def test_streaming_preserves_all_driver_counts_but_only_bounded_raw_samples():
    stream = LogStream()
    for sequence in range(2000):
        stream.feed(f"2026-11-05T00:00:00Z WARNING: bnxtnet: hwrm_send_msg:441: [vmnic4 : 0x0] "
                    f"HWRM cmd error HWRM_CFA_L2_FILTER_ALLOC seq {sequence}", sequence)
    result = stream.finish()
    assert len(result["analysis_rows"]) == 2000
    assert len(result["lines"]) <= 10
    assert result["scanned_line_count"] == 2000 and not result["full_raw_file_retained"]
