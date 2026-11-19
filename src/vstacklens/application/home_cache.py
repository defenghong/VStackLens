"""Small, disposable home projections; no database reads or credential storage."""
from __future__ import annotations

from dataclasses import fields, is_dataclass
from datetime import date, datetime
from enum import Enum
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile

from vstacklens.application.paths import app_data_dir


VERSION = 3
MAX_BYTES = 16 * 1024 * 1024
HOME_ONLY_EXCLUDED = {"archive_metadata", "customers", "deep_base", "task_types", "environment_groups"}
PRIVATE_KEYS = {"password", "passwd", "username", "api_key", "access_token", "authorization", "cookie"}


def home_payload(value):
    """Keep the rendered home model plain, independent of service DTO classes."""
    def plain(item):
        # Most values are scalars. Avoid expensive dataclass/Path/Enum checks
        # for every scalar in the large, already collected home projection.
        kind = type(item)
        if item is None or kind in (str, int, bool):
            return item
        if kind is float:
            return item if math.isfinite(item) else None
        if isinstance(item, dict):
            result = {}
            for key, child in item.items():
                name = str(key)
                if name.casefold() not in PRIVATE_KEYS:
                    result[name] = plain(child)
            return result
        if isinstance(item, (list, tuple, set)):
            return [plain(child) for child in item]
        if isinstance(item, Enum):
            return plain(item.value)
        if isinstance(item, (date, datetime)):
            return item.isoformat()
        if isinstance(item, Path):
            return str(item)
        if is_dataclass(item):
            if isinstance(item, type):
                raise TypeError("Unsupported home-cache value")
            return {field.name: plain(getattr(item, field.name)) for field in fields(item)
                    if field.name.casefold() not in PRIVATE_KEYS}
        if isinstance(item, float) and not math.isfinite(item):
            return None
        if item is None or isinstance(item, (str, int, float, bool)):
            return item
        raise TypeError("Unsupported home-cache value")

    return plain({key: item for key, item in value.items() if key not in HOME_ONLY_EXCLUDED})


def cache_directory(db_path: Path) -> Path:
    # Deliberately identical to caliber_cache's database namespace algorithm.
    namespace = hashlib.sha256(str(Path(db_path).resolve()).encode("utf-8")).hexdigest()[:24]
    return app_data_dir() / "cache" / "home" / namespace


def _read(path):
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _write(path, value):
    content = json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(content) > MAX_BYTES:
        raise ValueError("Home cache exceeds size limit")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".home-", suffix=".tmp", delete=False) as stream:
        temporary = Path(stream.name)
        stream.write(content)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _model_digest(model):
    content = json.dumps(model, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def load_home_cache(db_path, environment_id=None, run_id=None, *, group_key=None):
    """A group cache cannot be used for a different UUID partition on the same archive."""
    db_path = Path(db_path).resolve()
    directory = cache_directory(db_path)
    index = _read(directory / "index.json")
    if not index or index.get("version") != VERSION or index.get("db_path") != str(db_path):
        return None
    selected = environment_id if environment_id is not None else index.get("default_environment_id")
    selected_group = group_key
    if environment_id is None and selected_group is None:
        selected_group = index.get("default_group_key")
    pointers = index.get("groups" if selected_group is not None else "environments")
    if not isinstance(selected, str) or not selected or not isinstance(pointers, dict):
        return None
    if selected_group is not None and not isinstance(selected_group, str):
        return None
    entry = pointers.get(selected_group if selected_group is not None else selected)
    if not isinstance(entry, dict) or (run_id is not None and entry.get("run_id") != run_id):
        return None
    filename = entry.get("file", "")
    if not isinstance(filename, str) or not filename or Path(filename).name != filename:
        return None
    envelope = _read(directory / filename)
    if not envelope or envelope.get("version") != VERSION or envelope.get("db_path") != str(db_path):
        return None
    model = envelope.get("model")
    if not isinstance(model, dict) or model.get("has_data") is not True:
        return None
    try:
        if envelope.get("model_sha256") != _model_digest(model):
            return None
    except (TypeError, ValueError, RecursionError):
        return None
    if model.get("environment_id") != selected or model.get("run_id") != entry.get("run_id"):
        return None
    if model.get("group_key") != selected_group:
        return None
    if not isinstance(model.get("kpis"), list) or not model["kpis"]:
        return None
    return model


def store_home_cache(
    db_path, model, *, default_environment_id=None, requested_environment_id=None,
    group_key=None, default_group_key=None,
):
    """Only a confirmed refresh selects the pointer for the next cold startup."""
    db_path = Path(db_path).resolve()
    directory = cache_directory(db_path)
    index_path = directory / "index.json"
    index = _read(index_path)
    if (
        not index or index.get("version") != VERSION or index.get("db_path") != str(db_path)
        or not isinstance(index.get("environments"), dict) or not isinstance(index.get("groups"), dict)
    ):
        index = {"version": VERSION, "db_path": str(db_path), "environments": {}, "groups": {}}
    selected_group = group_key if group_key is not None else model.get("group_key")
    pointers = index["groups"] if selected_group is not None else index["environments"]
    index["default_environment_id"] = default_environment_id
    index["default_group_key"] = default_group_key
    if not model.get("has_data"):
        if not index_path.is_file():
            return False
        pointers.pop(selected_group if selected_group is not None else requested_environment_id, None)
        _write(index_path, index)
        return False
    payload = home_payload(model)
    environment_id = payload.get("environment_id")
    run_id = payload.get("run_id")
    if not environment_id or not run_id or payload.get("group_key") != selected_group:
        return False
    identity = json.dumps([environment_id, selected_group, run_id], ensure_ascii=False).encode("utf-8")
    filename = hashlib.sha256(identity).hexdigest() + ".json"
    _write(directory / filename, {
        "version": VERSION, "db_path": str(db_path), "model": payload, "model_sha256": _model_digest(payload),
    })
    pointers[selected_group if selected_group is not None else environment_id] = {"file": filename, "run_id": run_id}
    _write(index_path, index)
    return True


def publish_home_cache(
    db_path, model, default_run_id=None, environment_id=None, *, environment_group=None, default_group=None,
):
    """Worker-only adapter; an unavailable cache never prevents the real refresh."""
    from contextlib import closing
    import sqlite3

    try:
        default_environment = default_group.representative_id if default_group is not None else None
        if default_group is None and default_run_id and Path(db_path).is_file():
            uri = Path(db_path).resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True)) as conn:
                row = conn.execute(
                    "SELECT vcenter_id FROM inspection_runs WHERE run_id=?", (default_run_id,)
                ).fetchone()
                default_environment = row[0] if row else None
        return store_home_cache(
            db_path, model, default_environment_id=default_environment, requested_environment_id=environment_id,
            group_key=environment_group.key if environment_group is not None else None,
            default_group_key=default_group.key if default_group is not None else None,
        )
    except (OSError, TypeError, ValueError, sqlite3.Error, RecursionError):
        return False
