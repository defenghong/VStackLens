# 最佳实践规则包

规则编号、级别、阈值、适用范围、检查文案和参考文档均在 rules 下维护。
新增检查可复用已有采集字段和表达式。需要新的 SDK 字段时，先在采集层提供可区分空值和缺失值的事实。

- data_source.api_paths 指定采集组或现有字段。最常用的组是 bp_network、bp_host_config、bp_host_storage、bp_cluster_config、bp_storage、bp_vm_config 和 bp_vsan_config。
- data_source.foreach.source_path 可选，用于遍历端口组、VMkernel 或 LUN 等对象列表。未返回的列表是无法判断，确认返回的空列表是不适用。
- report.bestpractice.scope_fields／scope_when 是父对象适用条件，applicability_fields／applies_when 是单行适用条件。缺少前置证据为无法判断。
- required_fields 写判定前必须读取的字段。condition.fail_when 和 pass_when 使用安全表达式。两者都不匹配时为无法判断。
- observe 将客户可见的字段名映射到采集事实。manual_review_zh 用于需要外部证据的人工核对，命中时不判违规。
- severity_policy 支持按同一条事实分级。级别限 P1 至 P3。schema、规则装载和参数转换沿用标准引擎。

示例：要新增基于交换机 MTU 的检查，可复制一个网络规则，使用 bp_network.switches 作为遍历来源，
把 mtu 放进 required_fields 再编写条件。任务摘要按规则计数，单项的 checked_count 和 failed_count 按涉及对象计数。
