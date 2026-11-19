from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS

from vstacklens.deep.log_stream import read_diagnostic_file
from vstacklens.deep.host_preflight import read_log_settings


def test_ninety_thousand_lines_are_read_without_retaining_raw_file():
    calls = []
    class Manager:
        def BrowseDiagnosticLog(self, key, start, lines, host=None):
            calls.append((start, lines))
            count = min(lines, max(0, 90000 - start))
            values = [f"2026-11-05T00:00:00Z INFO ordinary entry {i}" for i in range(start, start + count)]
            return NS(lineStart=start, lineEnd=start + count - 1, lineText=values)
    result = read_diagnostic_file(Manager(), None, "vmkernel")
    assert result["read_complete"] and result["scanned_line_count"] == 90000
    assert result["page_size"] == 1000 and len(calls) == 91
    assert result["lines"] == [] and result["analysis_rows"] == []
    assert result["source_bytes_read"] > 1024 * 1024
    assert not result["full_raw_file_retained"]


def test_unsupported_page_size_falls_back_to_two_hundred():
    class InvalidArgument(Exception): pass
    class Manager:
        def BrowseDiagnosticLog(self, key, start, lines, host=None):
            if lines > 200:
                raise InvalidArgument()
            count = min(lines, max(0, 450 - start))
            return NS(lineStart=start, lineEnd=start + count - 1,
                      lineText=["2026-11-05T00:00:00Z INFO ordinary"] * count)
    result = read_diagnostic_file(Manager(), None, "hostd")
    assert result["read_complete"] and result["scanned_line_count"] == 450
    assert result["page_size"] == 200


def test_actual_times_and_rotation_parameters_are_preserved():
    start = datetime(2026, 11, 5, tzinfo=UTC)
    class Manager:
        def BrowseDiagnosticLog(self, key, start, lines, host=None):
            values = ["2026-11-05T01:00:00Z INFO ordinary", "2026-11-05T04:00:00Z INFO ordinary"] if start == 0 else []
            return NS(lineStart=start, lineEnd=start + len(values) - 1, lineText=values)
    result = read_diagnostic_file(Manager(), None, "hostd")
    assert result["window_start"] == "2026-11-05T01:00:00Z"
    assert result["window_end"] == "2026-11-05T04:00:00Z"
    options = [NS(key="Syslog.global.defaultSize", value=1024), NS(key="Syslog.global.defaultRotate", value=8),
               NS(key="Syslog.loggers.vmkernel.size", value=10240),
               NS(key="Syslog.global.logHost", value="udp://192.0.2.120:514")]
    settings = read_log_settings(NS(configManager=NS(advancedOption=NS(QueryOptions=lambda **kw: options))))
    assert settings["logger_rotation"]["vmkernel"]["size_kib"] == 10240
    assert settings["logger_rotation"]["hostd"]["size_kib"] == 1024
    assert settings["remote_log_servers"] == ["udp://192.0.2.120:514"]
