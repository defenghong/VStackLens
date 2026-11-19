from vstacklens.deep.analyzer import BUILTIN_DEEP_RULES
from vstacklens.deep.customer_text import CHINESE_SPACE, chinese_text


def test_every_rule_customer_text_has_no_chinese_to_chinese_whitespace():
    for rule in BUILTIN_DEEP_RULES:
        for text in (rule.title, rule.verification_guidance, rule.diagnosis_boundary, *rule.disconfirming_conditions):
            assert not CHINESE_SPACE.search(text), text


def test_chinese_spacing_cleanup_preserves_english_and_numbers():
    assert chinese_text("客户机操作系统 配置与客户机报告不一致") == "客户机操作系统配置与客户机报告不一致"
    assert chinese_text("支持级别为 legacy，需要确认") == "支持级别为旧版支持级别，需要确认"
    assert chinese_text("3 个 vSwitch/分布式交换机代理 的已知物理上联少于 2 条") == "3 个 vSwitch/分布式交换机代理的已知物理上联少于 2 条"
