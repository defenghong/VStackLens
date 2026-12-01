"""Execution and rollback writes that require maintenance mode."""
from .operations import OperationError

MAINTENANCE_REQUIRED = "MaintenanceRequired"
MAINTENANCE_MESSAGE = (
    "新主机已不在维护模式或未能核实维护状态（可能被人手动退出）。"
    "已停止，本次写调用未发出。请人工进入维护模式后重新核查。"
)


def requires_maintenance(step: int, direction: str) -> bool:
    return (direction == "execute" and 4 <= step <= 13) or (direction == "undo" and 4 <= step <= 8)


def require_maintenance(value) -> None:
    if value is not True:
        raise OperationError(MAINTENANCE_REQUIRED, MAINTENANCE_MESSAGE)
