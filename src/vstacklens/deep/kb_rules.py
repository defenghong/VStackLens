"""Load replaceable Deep knowledge rules and their engineering-only index."""
from __future__ import annotations

import csv
import hashlib
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

from vstacklens.deep.kb_predicates import Condition, VARIABLES, VersionCondition
from vstacklens.deep.presence import STATE_CHECKS
from vstacklens.resources import project_resource_path


LOG_CATEGORIES = {"vmkernel", "hostd", "vpxa", "vobd", "syslog", "vmkwarning", "vsan", "fdm", "vpxd"}
SOURCES = {"event", "config", "vsan_health", "nsx_alarm", "avi_event"} | {f"log:{name}" for name in LOG_CATEGORIES}
GROUPS = {"host", "host+object", "host+datastore", "host+vmnic", "host+vmk", "host+device", "cluster", "object"}
VERSION_FIELDS = {"driver_version", "firmware_version", "esxi_version"}
MATCH_FIELDS = {"event_ids", "log_regex", "value_unit", "health_checks", "config", "alarm_names"}
RULE_FIELDS = {
    "id", "title", "domain", "class", "sources", "match", "group_by", "evaluator", "params", "levels", "exclude",
    "meaning", "advice", "kb", "versions", "fixed_in", "verified", "note", "overlap", "supersedes", "still_present",
}
EVENT_PREFIXES = ("esx.problem.", "esx.clear.", "esx.audit.", "vob.user.", "vob.")
VOB_ID = re.compile(r"\[((?:esx\.(?:problem|clear|audit)\.)?[a-z][a-z0-9]*(?:\.[\w-]+){2,})\]", re.I)
WORD = re.compile(r"\w+")
ID_FORMAT = re.compile(r"KB-(STO|HOST|NET|CL|VC|VSAN|NSX|AVI)-[0-9]{3}")
REFERENCE_FORMAT = re.compile(r"(?:[A-Za-z][A-Za-z0-9]*-)*[A-Za-z][A-Za-z0-9]*-[0-9]{3}")


def log_category(value) -> str:
    name = str(value or "").strip().casefold()
    return "fdm" if name == "ha" else name


def event_id(value) -> str:
    return str(value or "").strip().casefold().removeprefix("vim.event.")


def event_alias(value) -> str:
    name = event_id(value)
    while prefix := next((prefix for prefix in EVENT_PREFIXES if name.startswith(prefix)), None):
        name = name.removeprefix(prefix)
    return name


def vob_ids(line: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(match[1] for match in VOB_ID.finditer(line)))


def _text(row, name, *, required=False) -> str:
    value = row.get(name, "")
    if not isinstance(value, str) or (required and not value.strip()):
        raise ValueError(f"invalid text field {name}")
    return value


def _strings(value, field) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item.strip() for item in value):
        raise ValueError(f"invalid list {field}")
    return tuple(value)


def _mapping(value, field) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"invalid mapping {field}")
    return value


def _number(value, field):
    import math

    if type(value) not in {float, int} or value < 0 or not math.isfinite(value):
        raise ValueError(f"invalid numeric field {field}")
    return value


@dataclass(frozen=True, slots=True)
class EventMember:
    identifier: str
    message: re.Pattern | None = None


@dataclass(frozen=True, slots=True)
class KnowledgeRule:
    id: str
    domain: str
    title: str
    meaning: str
    advice: str
    sources: tuple[str, ...]
    evaluator: str
    group_by: str
    still_present: str
    kb: tuple[int, ...]
    overlap: str
    supersedes: tuple[str, ...]
    ids: tuple[str, ...]
    pattern: re.Pattern | None
    value_unit: str
    levels: tuple[tuple[str, Condition], ...]
    exclusions: tuple[Condition, ...]
    checks: tuple[str, ...]
    alarm_names: tuple[str, ...]
    config: dict[str, Any]
    params: dict[str, Any]

    @property
    def observation_sources(self) -> tuple[str, ...]:
        if "log:vmkernel" in self.sources and "log:vmkwarning" not in self.sources:
            return (*self.sources, "log:vmkwarning")
        return self.sources


def _load_rule(value, groups: set[str]) -> KnowledgeRule:
    rule = _mapping(value, "rule")
    if set(rule) - RULE_FIELDS:
        raise ValueError("unknown rule field")
    identifier = _text(rule, "id", required=True)
    sources = _strings(rule.get("sources"), "sources")
    evaluator, group = rule.get("evaluator"), rule.get("group_by")
    if not ID_FORMAT.fullmatch(identifier) or rule.get("class") not in {"A", "B"}:
        raise ValueError("invalid rule identifier or class")
    if not sources or set(sources) - SOURCES or evaluator not in VARIABLES or group not in GROUPS:
        raise ValueError("unknown source, evaluator, or grouping")
    match = _mapping(rule.get("match"), "match")
    params = dict(_mapping(rule.get("params", {}), "params"))
    if set(match) - MATCH_FIELDS or set(params) - {
        "floor", "floor_by_media", "start_ids", "clear_ids", "timeout_ids", "retain_older", "retain_below_threshold",
    }:
        raise ValueError("unknown matching field or parameter")
    for name in ("retain_older", "retain_below_threshold"):
        if name in params and type(params[name]) is not bool:
            raise ValueError("history retention parameters require booleans")
    if "floor" in params:
        _number(params["floor"], "floor")
    if "floor_by_media" in params:
        floors = _mapping(params["floor_by_media"], "floor_by_media")
        if set(floors) - {"ssd", "default"} or "default" not in floors:
            raise ValueError("invalid media floors")
        for item in floors.values():
            _number(item, "floor_by_media")
    for name in ("start_ids", "clear_ids", "timeout_ids"):
        if name in params:
            params[name] = _strings(params[name], name)
    if evaluator == "pair" and not all(params.get(name) for name in ("start_ids", "clear_ids")):
        raise ValueError("paired rule requires start and clear identifiers")
    levels = []
    if not isinstance(rule.get("levels"), list):
        raise ValueError("invalid levels")
    for level in rule["levels"]:
        if set(_mapping(level, "level")) != {"level", "when"} or level["level"] not in {"P1", "P2", "P3"}:
            raise ValueError("invalid priority")
        levels.append((level["level"], Condition(level["when"], evaluator, groups)))
    pattern = _text(match, "log_regex")
    ids = _strings(match.get("event_ids", []), "event_ids")
    checks = _strings(match.get("health_checks", []), "health_checks")
    alarms = _strings(match.get("alarm_names", []), "alarm_names")
    config = _mapping(match.get("config", {}), "config")
    if set(config) - (VERSION_FIELDS | {"driver"}) or ("driver" in config and not isinstance(config["driver"], str)):
        raise ValueError("unknown configuration predicate")
    if evaluator == "config_match" and (not config or "config" not in sources):
        raise ValueError("configuration rule requires a condition")
    if evaluator == "health_status" and (not checks or "vsan_health" not in sources):
        raise ValueError("health rule requires test names")
    snapshot_rule = evaluator in {"config_match", "health_status"}
    presence = _text(rule, "still_present") or ("persistent" if snapshot_rule else "recent")
    if presence not in {"recent", "ended", "persistent"} | {f"state:{check}" for check in STATE_CHECKS}:
        raise ValueError("unknown still_present mode")
    if snapshot_rule and presence != "persistent":
        raise ValueError("configuration and health rules require persistent mode")
    if not (ids or pattern or checks or alarms or config):
        raise ValueError("rule has no matcher")
    unit = _text(match, "value_unit")
    if unit not in {"", "us", "ms", "pct", "count", "days"}:
        raise ValueError("unknown value unit")
    if any(re.search(r"\bKB(?:[- ]+[A-Z]{2,5}-|\s*)\d+", _text(rule, name), re.I) for name in ("title", "meaning", "advice")):
        raise ValueError("knowledge references belong in engineering fields")
    references = rule.get("kb")
    if not isinstance(references, list) or not references or any(type(value) is not int or value <= 0 for value in references):
        raise ValueError("invalid knowledge references")
    overlap = _text(rule, "overlap")
    supersedes = _strings(rule.get("supersedes", []), "supersedes")
    if any(not REFERENCE_FORMAT.fullmatch(ref) for ref in (overlap, *supersedes) if ref) or identifier in supersedes:
        raise ValueError("invalid rule reference")
    for name in VERSION_FIELDS & config.keys():
        value = config[name]
        if not isinstance(value, str):
            _strings(value, name)
    return KnowledgeRule(
        id=identifier, domain=_text(rule, "domain", required=True), title=_text(rule, "title", required=True),
        meaning=_text(rule, "meaning", required=True), advice=_text(rule, "advice", required=True),
        sources=sources, evaluator=evaluator, group_by=group, still_present=presence, kb=tuple(references), overlap=overlap, supersedes=supersedes,
        ids=ids, pattern=re.compile(pattern) if pattern else None, value_unit=unit, levels=tuple(levels), checks=checks, alarm_names=alarms,
        exclusions=tuple(Condition(expr, evaluator, groups) for expr in _strings(rule.get("exclude", []), "exclude")),
        config={name: VersionCondition(value) if name in VERSION_FIELDS else value for name, value in config.items()},
        params=params,
    )


@dataclass(slots=True)
class KnowledgeIndex:
    anchors: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    events: dict[str, dict[str, Any]] = field(default_factory=dict)

    def log_hits(self, line: str):
        for token in set(WORD.findall(line)):
            for row in self.anchors.get(token, ()):
                if row["feature"] in line:
                    yield row


def _references(row: dict) -> dict:
    return {"kb": row["kb_ids"].split(";")[:3], "titles": row["kb_titles"].split(" | ")[:3]}


def _load_index(directory: Path, errors: list[dict]) -> KnowledgeIndex:
    anchors = defaultdict(list)
    events = {}
    try:
        noise = tuple(line.strip() for line in (directory / "noise.txt").read_text(encoding="utf-8-sig").splitlines()
                      if line.strip() and not line.lstrip().startswith("#"))
        with (directory / "log_anchors.csv").open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                anchor = row["anchor"]
                # An interior word is a necessary condition for the exact substring.
                tokens = WORD.findall(anchor)[1:-1]
                if tokens and row["status"] != "noise" and not anchor.startswith(noise):
                    anchors[max(tokens, key=len)].append({"feature": anchor, **_references(row)})
        with (directory / "event_index.csv").open(encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                name = row["event_id"]
                events[event_id(name)] = {"feature": name, **_references(row)}
    except (OSError, UnicodeError, KeyError, TypeError, csv.Error) as exc:
        errors.append({"file": "c-index", "error_type": type(exc).__name__})
    return KnowledgeIndex(dict(anchors), events)


@dataclass(slots=True)
class KnowledgePack:
    rules: tuple[KnowledgeRule, ...]
    groups: dict[str, tuple[EventMember, ...]]
    index: KnowledgeIndex
    errors: list[dict]
    fingerprint: str
    log_rules: dict[str, tuple[KnowledgeRule, ...]]

    @property
    def event_ids(self) -> set[str]:
        names = {name for rule in self.rules if "event" in rule.sources for name in rule.ids}
        for rule in self.rules:
            if "event" in rule.sources:
                for key in ("start_ids", "clear_ids", "timeout_ids"):
                    names.update(rule.params.get(key, ()))
        for members in self.groups.values():
            names.update(member.identifier for member in members)
        names.update({"EnteredMaintenanceModeEvent", "ExitMaintenanceModeEvent"})
        return names

    def retain_log(self, category: str, line: str) -> bool:
        if category in {"vobd", "fdm"} and vob_ids(line):
            return True
        return (
            any(rule.pattern and rule.pattern.search(line) for rule in self.log_rules.get(category, ()))
            or next(self.index.log_hits(line), None) is not None
        )


def _rule_rows(content: str, file: str, errors: list[dict]):
    try:
        rows = yaml.safe_load(content)
        if not isinstance(rows, list):
            raise ValueError("rule file is not a list")
        yield from enumerate(rows, 1)
    except yaml.YAMLError:
        # Curated files are top-level lists. Isolate malformed items so their
        # well-formed neighbours remain available.
        chunks = re.split(r"(?m)(?=^-\s)", content)
        for index, chunk in enumerate(chunks[1:], 1):
            try:
                entry = yaml.safe_load(chunk)
                if not isinstance(entry, list) or len(entry) != 1:
                    raise ValueError("malformed rule item")
                yield index, entry[0]
            except (yaml.YAMLError, ValueError) as exc:
                errors.append({"file": file, "entry": index, "error_type": type(exc).__name__})
        if len(chunks) == 1:
            errors.append({"file": file, "error_type": "YAMLError"})


def _event_groups(path: Path, errors: list[dict]) -> dict[str, tuple[EventMember, ...]]:
    try:
        raw = _mapping(yaml.safe_load(path.read_text(encoding="utf-8-sig")), "event groups")
    except (OSError, UnicodeError, ValueError, yaml.YAMLError) as exc:
        errors.append({"file": path.name, "error_type": type(exc).__name__})
        return {}
    groups = {}
    for name, members in raw.items():
        try:
            if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_]+", name) or not isinstance(members, list):
                raise ValueError("invalid event group")
            groups[name] = tuple(
                EventMember(member) if isinstance(member, str) else
                EventMember(_text(member, "id", required=True), re.compile(_text(member, "message_regex", required=True)))
                for member in members
            )
        except (ValueError, TypeError, AttributeError, re.error) as exc:
            errors.append({"file": path.name, "group": str(name), "error_type": type(exc).__name__})
    return groups


def _pack_root() -> Path:
    installed = Path(sys.executable).resolve().parent / "rulepacks" / "deep-kb-v0"
    if getattr(sys, "frozen", False) and installed.is_dir():
        return installed
    return project_resource_path("rulepacks", "deep-kb-v0")


def load_knowledge_pack(root: Path | None = None) -> KnowledgePack:
    root = (Path(root) if root is not None else _pack_root()).resolve()
    watched = sorted((root / "rules").glob("*.yaml")) + [
        root / "event_groups.yaml", *(root / "c-index" / name for name in ("log_anchors.csv", "event_index.csv", "noise.txt")),
    ]
    signature = []
    for path in watched:
        try:
            info = path.stat()
        except OSError:
            signature.append((str(path),))
        else:
            signature.append((str(path), info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return _load_pack(root, tuple(signature))


@lru_cache(maxsize=4)
def _load_pack(root: Path, signature: tuple) -> KnowledgePack:
    errors = []
    groups = _event_groups(root / "event_groups.yaml", errors)
    rules, seen = [], set()
    digest = hashlib.sha256()
    if groups:
        digest.update(repr(groups).encode("utf-8"))
    paths = sorted((root / "rules").glob("*.yaml"))
    if not paths:
        errors.append({"file": "rules", "error_type": "FileNotFoundError"})
    for path in paths:
        try:
            content = path.read_text(encoding="utf-8-sig")
            digest.update(path.name.encode("utf-8"))
            digest.update(content.encode("utf-8"))
            for index, item in _rule_rows(content, path.name, errors):
                try:
                    rule = _load_rule(item, set(groups))
                    if rule.id in seen:
                        raise ValueError("duplicate rule identifier")
                    seen.add(rule.id)
                    rules.append(rule)
                except (ValueError, TypeError, SyntaxError, re.error) as exc:
                    identifier = item.get("id", "") if isinstance(item, dict) else ""
                    errors.append({"file": path.name, "entry": index, "rule_id": identifier, "error_type": type(exc).__name__, "reason": str(exc)})
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append({"file": path.name, "error_type": type(exc).__name__})
    index = _load_index(root / "c-index", errors)
    log_rules = {
        category: tuple(rule for rule in rules if f"log:{category}" in rule.observation_sources)
        for category in LOG_CATEGORIES
    }
    return KnowledgePack(tuple(rules), groups, index, errors, digest.hexdigest(), log_rules)
