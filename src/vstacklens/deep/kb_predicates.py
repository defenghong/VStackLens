"""Parse the vocabulary supported by Deep knowledge rules without executing expressions."""
from __future__ import annotations

import ast
import math
import operator
import re
from collections.abc import Callable, Mapping


VARIABLES = {
    "presence": {"count", "max"},
    "count": {"count", "max", "count_24h_max", "count_7d"},
    "pair": {"count", "max_duration_s", "count_24h_max", "count_7d", "unresolved", "timed_out", "uplinks_left"},
    "config_match": {"matched"},
    "health_status": {"status"},
}
PREDICATES = {
    "media_ssd", "device_backs_datastore", "device_in_inventory", "device_is_vsan",
    "device_is_boot", "vmk_critical", "path_dead_now", "in_maintenance",
    "vmnic_is_uplink", "vmnic_never_up", "host_wide_link_down",
    "current_redundancy_lost", "current_connectivity_down", "snapshot_link_down", "recent_link_down",
}
CALLS = {"near_event", "task_failed", "object_name_in", "event_is", "adapter_driver_in", "host_rule_hit"}
TASK_TYPES = {"enter_maintenance", "vmotion", "power_on"}
COMPARISONS = {
    ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Gt: operator.gt,
    ast.GtE: operator.ge, ast.Lt: operator.lt, ast.LtE: operator.le,
}
VERSION_OPS = {
    "==": operator.eq, "!=": operator.ne, ">": operator.gt,
    ">=": operator.ge, "<": operator.lt, "<=": operator.le,
}


def _literal(node: ast.AST, *, allow_bare_name: bool = False):
    if isinstance(node, ast.Constant) and type(node.value) in {str, int, float}:
        if not isinstance(node.value, float) or math.isfinite(node.value):
            return node.value
    if isinstance(node, (ast.List, ast.Tuple)):
        values = tuple(_literal(item) for item in node.elts)
        if all(isinstance(value, str) for value in values):
            return values
    if allow_bare_name and isinstance(node, ast.Name):
        return node.id
    raise ValueError("unsupported rule literal")


def _arguments(node: ast.Call, groups: set[str]) -> tuple:
    if not isinstance(node.func, ast.Name) or node.func.id not in CALLS or node.keywords:
        raise ValueError("unknown rule predicate")
    name = node.func.id
    args = tuple(_literal(arg, allow_bare_name=name in {"near_event", "task_failed"}) for arg in node.args)
    if name == "near_event":
        if len(args) != 2 or not isinstance(args[0], str) or args[0] not in groups or type(args[1]) not in {float, int} or args[1] < 0:
            raise ValueError("invalid event group or interval")
    elif name == "task_failed":
        if len(args) != 1 or not isinstance(args[0], str) or args[0] not in TASK_TYPES:
            raise ValueError("unknown task type")
    elif name == "host_rule_hit":
        if len(args) != 1 or not isinstance(args[0], str) or not re.fullmatch(r"KB-[A-Z]{2,5}-[0-9]{3}", args[0]):
            raise ValueError("predicate requires a knowledge rule identifier")
    elif len(args) != 1 or not isinstance(args[0], tuple) or not args[0]:
        raise ValueError("predicate requires a nonempty string list")
    return args


class Condition:
    def __init__(self, expression: str, evaluator: str, groups: set[str]) -> None:
        if not isinstance(expression, str) or not expression.strip() or len(expression) > 1024:
            raise ValueError("invalid rule condition")
        self.root = ast.parse(expression.strip(), mode="eval").body
        self.arguments: dict[int, tuple] = {}
        self.names: set[str] = set()
        self.host_rules: set[str] = set()
        names = VARIABLES[evaluator] | PREDICATES
        for node in ast.walk(self.root):
            if isinstance(node, ast.Name):
                self.names.add(node.id)
            elif isinstance(node, ast.Call):
                args = self.arguments[id(node)] = _arguments(node, groups)
                if node.func.id == "host_rule_hit":
                    self.host_rules.add(args[0])
        self._validate(self.root, names)

    def _validate(self, node: ast.AST, names: set[str]) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            for item in node.values:
                self._validate(item, names)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._validate(node.operand, names)
        elif isinstance(node, ast.Compare) and all(type(op) in COMPARISONS for op in node.ops):
            for item in (node.left, *node.comparators):
                self._validate(item, names)
        elif isinstance(node, ast.Name) and node.id in names:
            return
        elif isinstance(node, ast.Call) and id(node) in self.arguments:
            return
        elif isinstance(node, ast.Constant) and not isinstance(_literal(node), tuple):
            return
        else:
            raise ValueError("unsupported rule expression")

    def test(self, values: Mapping[str, object], call: Callable[..., bool | None]) -> bool | None:
        result = self._value(self.root, values, call)
        return None if result is None else bool(result)

    def _value(self, node: ast.AST, values: Mapping, call: Callable):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            return values.get(node.id)
        if isinstance(node, ast.Call):
            return call(node.func.id, *self.arguments[id(node)])
        if isinstance(node, ast.UnaryOp):
            value = self._value(node.operand, values, call)
            return None if value is None else not value
        if isinstance(node, ast.BoolOp):
            known = [self._value(item, values, call) for item in node.values]
            if isinstance(node.op, ast.And):
                return False if any(value is not None and not value for value in known) else None if None in known else True
            return True if any(known) else None if None in known else False
        left = self._value(node.left, values, call)
        unknown = False
        for op, expr in zip(node.ops, node.comparators):
            right = self._value(expr, values, call)
            if left is None or right is None:
                unknown = True
            else:
                try:
                    if not COMPARISONS[type(op)](left, right):
                        return False
                except TypeError:
                    unknown = True
            left = right
        return None if unknown else True


def _version(value) -> tuple[int, ...] | None:
    match = re.fullmatch(r"(\d+(?:\.\d+)*)(?:[-+][^\s]+)?", str(value or "").strip())
    if not match:
        return None
    parts = [int(part) for part in match[1].split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


class VersionCondition:
    def __init__(self, expression: str | list[str]) -> None:
        self.conditions = []
        for condition in [expression] if isinstance(expression, str) else expression:
            match = re.fullmatch(r"(>=|<=|==|!=|>|<)\s*(.+)", condition.strip())
            if not match:
                raise ValueError("invalid version condition")
            op, targets = match.groups()
            versions = tuple(_version(part) for part in targets.split("|"))
            if not all(versions) or (len(versions) > 1 and op != "=="):
                raise ValueError("invalid version range or alternatives")
            self.conditions.append((op, versions))
        if not self.conditions:
            raise ValueError("empty version condition")

    def matches(self, version) -> bool | None:
        value = _version(version)
        if value is None:
            return None
        return all(any(VERSION_OPS[op](value, target) for target in alternatives) for op, alternatives in self.conditions)
