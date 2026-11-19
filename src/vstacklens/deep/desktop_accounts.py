"""In-memory account selection and internal collection tuning for Deep desktop."""
import hashlib
import json
from pathlib import Path

from vstacklens.deep.connection import EsxiHostConnectionInfo


def account_key(host):
    return str(host.get("key") or host.get("host_id") or host.get("address") or host["name"])


def credential_fingerprint(username, password):
    return hashlib.sha256((username + "\0" + password).encode()).digest()


def resolve_accounts(hosts, *, common_enabled=False, common_username="", common_password="", rows=None):
    result = []
    for host in hosts:
        row = (rows or {}).get(account_key(host), {})
        if common_enabled and not row.get("override"):
            username, password = common_username.strip(), common_password
        else:
            username, password = str(row.get("username") or "").strip(), row.get("password") or ""
        if username and password:
            result.append(EsxiHostConnectionInfo(host["name"], host["address"], username, password))
    return result


def load_collection_tuning(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (ValueError, OSError):
        data = {}
    result = {}
    for key, default, maximum in (("deep_direct_concurrency", 8, 64), ("deep_vcenter_concurrency", 4, 16)):
        try:
            value = int(data.get(key, default))
        except (TypeError, ValueError):
            value = default
        result[key] = value if 1 <= value <= maximum else default
    return result
