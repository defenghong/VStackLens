"""Only the boundaries of translated terms are normalized in customer prose."""
import pytest

from vstacklens.deep.customer_text import chinese_text
from vstacklens.reports.customer_view import customer_prose, customer_wording


@pytest.mark.parametrize(("source", "expected"), [
    ("根据业务等级启用合适的 Admission Control 策略。", "根据业务等级启用合适的准入控制策略。"),
    ("启用并配置 Admission Control 策略", "启用并配置准入控制策略"),
    ("HA Admission Control 未启用", "HA 准入控制未启用"),
    ("数据存储 Thin Provisioning 超分配置", "数据存储精简置备超分配置"),
    ("检查 Balloon/Swap 指标", "检查内存气球回收或交换指标"),
    ("CPU Ready 12%，可用", "处理器就绪率 12%，可用"),
    ("检查 Storage Policy 、HA 和 MTU 1500", "检查存储策略、HA 和 MTU 1500"),
    ("不合理 Limit 配置", "不合理的资源限制配置"),
    ("原有 中文间距", "原有 中文间距"),
])
def test_standard_preserves_nontranslated_spacing(source, expected):
    assert customer_wording(source) == expected


def test_report_prose_keeps_the_original_asset_name_and_deep_translation_spacing():
    assert customer_prose("对象 Admission Control Test 需核对 Admission Control 策略。",
                          protected=("Admission Control Test",)) == "对象 Admission Control Test 需核对准入控制策略。"
    assert chinese_text("检查 HA Admission Control 策略，值为 12%") == "检查 HA 准入控制策略，值为 12%"
