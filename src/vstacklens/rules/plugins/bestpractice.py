"""Evaluate data-defined assertions against collected scalar facts and rows."""
from __future__ import annotations

import ast
import re
from typing import Any

from vstacklens.core.enums import DataQuality, RuleResultStatus
from vstacklens.rules.safe_expression import SafeExpressionEngine
from vstacklens.rules.plugins.bestpractice_options import evaluate_option

ORDER = {"P1": 1, "P2": 2, "P3": 3}
PASSED = RuleResultStatus.PASSED
FAILED = RuleResultStatus.FAILED
UNAVAILABLE = RuleResultStatus.UNAVAILABLE
NOT_APPLICABLE = RuleResultStatus.NOT_APPLICABLE


def _value(values, path):
    value = values
    for key in path.split("."):
        value = value.get(key) if isinstance(value, dict) else None
    return value


def _known(values, keys):
    return all(_value(values, key) is not None for key in keys)


class _CheckExpression(SafeExpressionEngine):
    # Guards such as value != None and value < limit protect missing input.
    # Keep standard rule evaluation unchanged.
    def _eval_node(self, node, context):
        if isinstance(node, ast.BoolOp):
            values = (self._eval_node(value, context) for value in node.values)
            return all(values) if isinstance(node.op, ast.And) else any(values)
        return super()._eval_node(node, context)


class BestPracticePlugin:
    """Collection failures remain unknown, even for predicates with negative tests."""

    name = "bestpractice"

    def __init__(self):
        self.expression = _CheckExpression()

    def execute(self, rule, target, parameters, severity):
        settings = rule.report.get("bestpractice") or {}
        facts = target.properties
        foreach = rule.data_source.foreach
        rows = _value(facts, foreach["source_path"]) if foreach else [{}]
        if facts.get("collection_status") == "failed":
            records = [self._record(target, {}, UNAVAILABLE, None, None, "未取得本项配置资料。")]
        elif not _known(facts, settings.get("scope_fields", [])):
            records = [self._record(target, {}, UNAVAILABLE, None, None, "未取得判定适用范围的资料。")]
        elif settings.get("scope_when") and not self.expression.evaluate(settings["scope_when"], facts):
            records = [self._record(target, {}, NOT_APPLICABLE, None, None, "本对象不在本项检查范围。")]
        elif not isinstance(rows, list):
            records = [self._record(target, {}, UNAVAILABLE, None, None, "未取得本项配置资料。")]
        else:
            records = [self._evaluate(rule, target, settings, row, parameters, severity) for row in rows]
        if not records:
            records = [self._record(target, {}, NOT_APPLICABLE, None, None, "没有符合检查范围的对象。")]
        levels = {row["level"] for row in records if row["level"] in ORDER}
        status = summarize_status(records)
        level = min(levels, key=ORDER.__getitem__) if levels else None
        actual = records[0]["observed"] if len(records) == 1 else None
        return {
            "result_status": status, "risk_level": level, "observed_value": actual,
            "expected_value": rule.evidence_schema.get("expected_value"),
            "data_quality": DataQuality.MISSING if status is UNAVAILABLE else DataQuality.COMPLETE,
            "evidence": {"bestpractice_objects": records},
            "error_message": None,
        }

    def _evaluate(self, rule, target, settings, row, parameters, severity):
        if not isinstance(row, dict):
            return self._record(target, {}, UNAVAILABLE, None, None, "采集记录格式不可用。")
        values = {**target.properties, **row, **parameters}
        observed = {label: _value(values, path) for label, path in settings.get("observe", {}).items()}
        observed = observed or None
        if not _known(values, settings.get("applicability_fields", [])):
            return self._record(target, row, UNAVAILABLE, None, observed, "适用条件资料不足。")
        applies = settings.get("applies_when")
        if applies and not self.expression.evaluate(applies, values):
            return self._record(target, row, NOT_APPLICABLE, None, observed, "本对象不在本项检查范围。")
        if option := settings.get("option"):
            status, observed, detail = evaluate_option(option, values)
            return self._record(target, row, status, "P3" if status is FAILED else None, observed, detail)
        if not _known(values, settings.get("required_fields", [])):
            return self._record(target, row, UNAVAILABLE, None, observed, settings.get("missing_zh", "判定所需配置未采集到。"))
        try:
            if rule.condition.fail_when and self.expression.evaluate(rule.condition.fail_when, values):
                if manual := settings.get("manual_review_zh"):
                    # Interpolate simple fact names only, preserving literal
                    # messages used by the existing manual review rules.
                    detail = re.sub(
                        r"\{([A-Za-z_][A-Za-z0-9_]*)\}",
                        lambda match: str(values.get(match[1]) or "未采集到"),
                        manual,
                    )
                    return self._record(target, row, UNAVAILABLE, None, observed, detail, manual_review=True)
                level = severity(rule, values).value
                detail = rule.report_fields.failed_summary_zh or "已确认不符合本项要求。"
                return self._record(target, row, FAILED, level, observed, detail)
            if rule.condition.pass_when and self.expression.evaluate(rule.condition.pass_when, values):
                return self._record(target, row, PASSED, None, observed, "已确认符合本项要求。")
        except (TypeError, ValueError):
            return self._record(target, row, UNAVAILABLE, None, observed, "判定所需配置值不可用。")
        return self._record(target, row, UNAVAILABLE, None, observed, settings.get("missing_zh", "资料不足，无法确认本项是否符合。"))

    @staticmethod
    def _record(target, row, status, level, observed, detail, *, manual_review=False) -> dict[str, Any]:
        label = str(row.get("label") or "")
        return {
            "object_type": target.object_type,
            "object_name": f"{target.object_name} / {label}" if label else target.object_name,
            "object_path": f"{target.object_path}/{label}" if label else target.object_path,
            "status": status.value,
            "level": level,
            "observed": observed,
            "detail_zh": detail,
            "manual_review": manual_review,
        }


def summarize_status(records):
    """One confirmed violation is visible even if another object is unread."""
    states = {row["status"] for row in records}
    for value in (FAILED, UNAVAILABLE, PASSED):
        if value.value in states:
            return value
    return NOT_APPLICABLE
