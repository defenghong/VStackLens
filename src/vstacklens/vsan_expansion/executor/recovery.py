"""Shared undo progress and forward-execution lock, without SDK operations."""
from copy import deepcopy

INTERRUPTED = "撤销中断，续撤时先读回核实"


def undo_started(state):
    return state.get("phase") == "undo" or bool(state.get("undo_journal")) or state.get("status") == "rolled_back" or any(e.get("action") in ("撤销步骤开始", "已执行撤销", "已执行模拟撤销") for e in state.get("events", []))


def forward_block_reason(record_id="<记录号>"):
    return f"这条记录已开始撤销，只能用 undo --record {record_id} --yes 续撤；要重新扩容请撤销完成后重新生成方案"


def restored_journal(state):
    journal = deepcopy(state.get("undo_journal", {}))
    for event in state.get("events", []):
        if event.get("action") == "撤销步骤开始" and event.get("step") is not None:
            journal.setdefault(str(event["step"]), {"status":"running", "started_at":event.get("at"), "source":"旧记录的开始事件"})
        elif event.get("action") in ("已执行撤销", "已执行模拟撤销") and event.get("rollback_step") is not None:
            key = str(event["rollback_step"])
            journal[key] = {**journal.get(key, {}), "status":"completed", "completed_at":event.get("at"), "source":"完成事件"}
    if not journal and state.get("phase") == "undo" and state.get("status") != "rolled_back" and state.get("current_step") is not None:
        journal[str(state["current_step"])] = {"status":"running", "source":"旧撤销阶段的当前步骤，续撤时先读回核实"}
    return journal


def undo_step_status(journal, step):
    row = journal.get(str(step))
    return "已撤销" if row and row.get("status") == "completed" else INTERRUPTED if str(step) in journal else "待撤销"


def undo_progress(state, rows):
    journal = state.get("undo_journal", {})
    done = [r["step"] for r in rows if undo_step_status(journal,r["step"]) == "已撤销"]
    remaining = [r["step"] for r in rows if undo_step_status(journal,r["step"]) != "已撤销"]
    interrupted = [r["step"] for r in rows if undo_step_status(journal,r["step"]) == INTERRUPTED]
    started = undo_started(state)
    current = state.get("current_step")
    where = f"第 {interrupted[0]} 步" if interrupted else f"第 {current} 步完成后" if current in done else f"第 {current} 步前"
    numbers = lambda values: "、".join(str(v) for v in values) or "无"
    label = "撤销完成" if state.get("status") == "rolled_back" else "撤销中途中断" if started else "尚未开始撤销"
    summary = f"已撤步骤：{numbers(done)}；中断位置：{where}；还剩步骤：{numbers(remaining)}" if started and state.get("status") != "rolled_back" else f"已撤步骤：{numbers(done)}；还剩步骤：{numbers(remaining)}"
    return {"started":started, "label":label, "summary":summary, "completed_steps":done,
            "interrupted_step":interrupted[0] if interrupted else None, "remaining_steps":remaining}


def undo_resume_hint(record_id):
    return f"可先用 undo --record {record_id} --list 审阅，再用 undo --record {record_id} --yes 续撤。"
