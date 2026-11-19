from __future__ import annotations

import re
from datetime import datetime
from typing import Any


SIGNAL_PATTERN = re.compile(
    r"\b(?:warn(?:ing)?|error|failed|failure|panic|exception|timeout|timed out|APD|PDL)\b"
    r"|performance has deteriorated|I/O latency increased|Lost connection to the server"
    r"|Restored connection|all paths down|permanent device loss|device reset|path failure"
    r"|linkstate|link state|vmnic\d+.{0,100}\b(?:down|up|lost|restored)\b"
    r"|failover|isolation|not protected|ha restart",
    re.IGNORECASE,
)


def remaining_bytes(budget: dict[str, Any]) -> int:
    return max(
        0,
        int(budget["max_bytes"]) - int(budget.get("used_bytes", 0))
        - int(budget.get("probe_bytes", 0)),
    )


def scoped_budget(parent: dict[str, Any], limit: int) -> dict[str, Any]:
    return {
        **parent,
        "max_bytes": min(max(0, int(limit)), remaining_bytes(parent)),
        "used_bytes": 0,
        "probe_bytes": 0,
    }


def settle_budget(parent: dict[str, Any], child: dict[str, Any]) -> None:
    for key in ("used_bytes", "probe_bytes"):
        parent[key] = int(parent.get(key, 0)) + int(child.get(key, 0))


class FairLogBudgets:
    """Reserve an equal share for every unvisited host and carry unused bytes forward."""

    def __init__(self, parent: dict[str, Any], host_count: int) -> None:
        self.parent = parent
        self.pending = max(1, host_count)
        self.minimum_share = remaining_bytes(parent) // self.pending

    def take(self) -> dict[str, Any]:
        self.pending = max(0, self.pending - 1)
        limit = remaining_bytes(self.parent) - self.pending * self.minimum_share
        return scoped_budget(self.parent, limit)

    def settle(self, child: dict[str, Any]) -> None:
        settle_budget(self.parent, child)


class LogLineSelection:
    """Select during page decoding; ordinary timestamped lines become counts only."""

    def __init__(self) -> None:
        self.ordinary_count = 0
        self.ordinary_first: datetime | None = None
        self.ordinary_last: datetime | None = None
        self.first: datetime | None = None
        self.last: datetime | None = None

    def keep(self, line: str, timestamp: datetime | None) -> bool:
        if timestamp is not None:
            self.first = min(self.first, timestamp) if self.first else timestamp
            self.last = max(self.last, timestamp) if self.last else timestamp
        # Unknown-time rows may be continuation/evidence lines; never silently drop them.
        if timestamp is None or SIGNAL_PATTERN.search(line):
            return True
        self.ordinary_count += 1
        self.ordinary_first = min(self.ordinary_first, timestamp) if self.ordinary_first else timestamp
        self.ordinary_last = max(self.ordinary_last, timestamp) if self.ordinary_last else timestamp
        return False

    def summary(self) -> dict[str, Any]:
        def iso(value: datetime | None) -> str | None:
            return value.isoformat().replace("+00:00", "Z") if value else None

        return {
            "selection_mode": "streamed_signals",
            "ordinary_line_count": self.ordinary_count,
            "ordinary_first_time": iso(self.ordinary_first),
            "ordinary_last_time": iso(self.ordinary_last),
            "window_start": iso(self.first),
            "window_end": iso(self.last),
        }
