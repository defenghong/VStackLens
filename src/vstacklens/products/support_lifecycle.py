"""Verified offline general-support dates, keyed by exact product train."""
import re

_NSX_KB = "https://knowledge.broadcom.com/external/article/421705"
_AVI_KB = "https://knowledge.broadcom.com/external/article/"
_DATES = {
    ("nsx", "3.0"): ("2025-04-07", _NSX_KB),
    ("nsx", "3.1"): ("2025-04-07", _NSX_KB),
    ("nsx", "3.2"): ("2025-10-02", _NSX_KB),
    ("avi", "20.1"): ("2024-12-31", _AVI_KB + "312811"),
    ("avi", "21.1"): ("2024-12-31", _AVI_KB + "312803"),
}


def general_support(product, version):
    match = re.fullmatch(r"([0-9]+\.[0-9]+)(?:\.[0-9]+)*", version or "")
    entry = _DATES.get((product, match.group(1))) if match else None
    return {"end_date": entry[0], "source": entry[1]} if entry else {}
