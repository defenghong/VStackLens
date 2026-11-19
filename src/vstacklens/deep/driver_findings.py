"""Count driver error cycles once per physical NIC."""
from collections import Counter, defaultdict
from bisect import bisect_left


def _cycles(rows):
    commands = {(row["parsed_signal"]["sequence"], row["timestamp"]) for row in rows if row["parsed_signal"].get("sequence")}
    times = sorted(stamp for _, stamp in commands)
    counts = Counter(times)
    for stamp in {row["timestamp"] for row in rows if not row["parsed_signal"].get("sequence")}:
        index = bisect_left(times, stamp)
        # A firmware command and its adjacent companion messages represent one cycle.
        if not any(abs((stamp - other).total_seconds()) <= 1 for other in times[max(0, index - 1):index + 1]):
            counts[stamp] += 1
    return counts


def driver_ports(groups):
    ports = defaultdict(list)
    cycles = defaultdict(Counter)
    for (host, nic, _driver, _error_type), rows in groups.items():
        ports[host, nic].extend(rows)
        # Different diagnostics at one timestamp can describe the same command.
        cycles[host, nic] |= _cycles(rows)
    for key, rows in ports.items():
        yield key, sorted(rows, key=lambda row: row["timestamp"]), sorted(cycles[key].elements())
