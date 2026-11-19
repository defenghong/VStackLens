"""Customer labels for already saved product judgments; never rerun policy."""
from __future__ import annotations


SAVED_STATUS_LABELS = {
    "passed": "通过", "problem": "需要关注", "insufficient": "资料不足", "not_in_scope": "不适用",
    "display": "仅展示", "ungraded": "需核对", "hidden": "不进入客户报告", "native": "设备告警检查",
}


def check_presentation(check):
    from vstacklens.desktop.product_inspection import STATUS_NAMES
    from vstacklens.desktop.presentation import ui_text
    from vstacklens.products.customer_text import client_text
    from vstacklens.products.customer_report import _check_result

    saved = check.get("risk_assessment")
    if not isinstance(saved, dict) or not saved:
        return {
            "key": check.get("status"), "label": STATUS_NAMES.get(check.get("status"), "资料不足"),
            "fact": ui_text(check.get("summary") or ""), "limitations": [],
            "title": ui_text(check.get("title") or "检查记录"),
        }
    state = saved.get("state", "insufficient")
    caption = SAVED_STATUS_LABELS.get(state, "资料不足")
    if check.get("status") == "not_deployed":
        caption = "未部署"
    caption = saved.get("applicability_note") or caption
    limitations = list(dict.fromkeys(client_text(text) for text in saved.get("limitations", []) if text))
    fact = _check_result(check, state)
    if state == "passed" and limitations:
        caption = "已读部分通过"
        fact = " ".join(dict.fromkeys([fact, *limitations]))
    return {
        "key": state, "label": caption, "fact": client_text(fact), "limitations": limitations,
        "title": client_text(check.get("title") or "检查记录"),
    }
