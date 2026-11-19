"""Event types shared by acquisition and historical rule definitions."""
from __future__ import annotations

import re
from typing import Any

from vstacklens.deep.history_records import event_class


EVENT_TYPES_BY_RULE = {
    "NET-DEEP-001": (
        "esx.problem.net.vmnic.linkstate.down", "esx.clear.net.vmnic.linkstate.up",
        "esx.problem.net.vmnic.linkstate.up",
    ),
    "NET-DEEP-002": (
        "HostConnectionLostEvent", "HostCnxFailedNetworkErrorEvent",
        "HostCnxFailedNoConnectionEvent", "HostCnxFailedTimeoutEvent", "HostConnectedEvent",
    ),
    "STO-DEEP-001": (
        "esx.problem.storage.apd.start", "esx.clear.storage.apd.exit",
        "esx.problem.scsi.device.state.permanentloss",
    ),
    "STO-DEEP-002": (
        "esx.problem.vmfs.nfs.server.disconnect", "esx.clear.vmfs.nfs.server.reconnect",
        "esx.problem.vmfs.heartbeat.timedout",
    ),
    "COMPUTE-DEEP-001": (
        "VmFailedMigrateEvent", "VmRelocateFailedEvent", "MigrationErrorEvent",
        "MigrationHostErrorEvent", "MigrationResourceErrorEvent",
        "VmFailedToPowerOnEvent", "VmFailedToPowerOffEvent", "TaskEvent",
    ),
    "COMPUTE-DEEP-002": (
        "VmResettingEvent", "VmDasBeingResetEvent", "VmFailedToResetEvent",
        "VmFailedToRebootGuestEvent", "VmDasResetFailedEvent",
    ),
    "CL-DEEP-002": (
        "DasHostFailedEvent", "DasHostIsolatedEvent", "DasClusterIsolatedEvent",
        "DasAgentUnavailableEvent", "HostDasErrorEvent", "InsufficientFailoverResourcesEvent",
        "VmDasResetFailedEvent", "VmDasUpdateErrorEvent",
    ),
    "CL-DEEP-003": (
        "DrsInvocationFailedEvent", "DrsResourceConfigureFailedEvent", "DrsRuleViolationEvent",
        "DrsSoftRuleViolationEvent",
    ),
    "CL-DEEP-006": (
        "EnteredMaintenanceModeEvent", "EnteringMaintenanceModeEvent", "ExitMaintenanceModeEvent",
    ),
    "CL-DEEP-007": ("AlarmStatusChangedEvent",),
    "environment.statistics": ("DrsVmMigratedEvent", "DrsVmPoweredOnEvent", "VmMigratedEvent"),
}

_EXTENDED_RELEVANCE = re.compile(
    r"(?:vmnic.*linkstate|storage\.(?:apd|pdl)|scsi.*permanentloss|"
    r"nfs.*(?:disconnect|connect|latency)|vmfs.*(?:heartbeat|apd|pdl)|"
    r"(?:^|[.])ha[.].*(?:fail|isola|protect|restart)|drs.*(?:fail|violation))",
    re.IGNORECASE,
)
MIGRATION_SUCCESSES = {"VmMigratedEvent", "DrsVmMigratedEvent", "VmRelocatedEvent"}


def event_type_filters(manager: Any = None) -> list[str]:
    result = {item for types in EVENT_TYPES_BY_RULE.values() for item in types} | MIGRATION_SUCCESSES
    try:
        descriptions = getattr(getattr(manager, "description", None), "eventInfo", []) or []
        for info in descriptions:
            value = getattr(info, "key", None) or getattr(info, "eventType", "") or ""
            key = str(getattr(value, "_wsdlName", None) or getattr(value, "__name__", None) or value)
            key = key.rsplit(".", 1)[-1] if isinstance(value, type) else key
            if key and _EXTENDED_RELEVANCE.search(key):
                result.add(key)
    except Exception:
        # Static supported types remain usable if version discovery is denied.
        pass
    return sorted(result)


def event_value(event: Any, name: str, default: Any = None) -> Any:
    return event.get(name, default) if isinstance(event, dict) else getattr(event, name, default)


def event_message(event: Any) -> str:
    return str(
        event_value(event, "fullFormattedMessage")
        or event_value(event, "message", "") or ""
    )


def event_types(event: Any) -> set[str]:
    values = {
        str(event_value(event, name, "") or "")
        for name in ("event_type", "event_type_id", "eventTypeId", "eventId")
    }
    values.add(event_class(event))
    return {name.casefold() for value in values if value for name in (value, value.rsplit(".", 1)[-1])}


def alarm_transition(event: Any) -> tuple[str, str, str] | None:
    match = re.search(
        r"""Alarm\s+['"](.+?)['"].*?changed\s+from\s+(\w+)\s+to\s+(\w+)""",
        event_message(event), re.IGNORECASE,
    )
    if not match:
        return None
    return match.group(1), match.group(2).casefold(), match.group(3).casefold()


def normal_drs_migration(event: Any) -> bool:
    return bool(event_types(event) & {"drsvmmigratedevent", "drsvmpoweredonevent", "vmmigratedevent"})


def vm_power_operation(event: Any) -> bool:
    types = event_types(event)
    return bool(types & {"vmfailedtopoweronevent", "vmfailedtopoweroffevent"} or (
        "taskevent" in types and re.search(r"\bpower[ -]?(?:on|off)\b", event_message(event), re.I)
    ))


def matches_event(rule_id: str, event: Any) -> bool:
    """Match concrete failure types first; generic text only adds a specific signal."""
    text = event_message(event)
    lowered = text.casefold()
    types = event_types(event)
    transition = alarm_transition(event)
    if "vmreconfiguredevent" in types or re.search(r"\bnfc\b", text, re.IGNORECASE):
        return False
    if normal_drs_migration(event) or "vmrelocatedevent" in types:
        return False
    if transition and transition[2] in {"green", "gray"}:
        return False
    if re.search(r"HA Protected|HA will attempt to restart it after a failure", text, re.IGNORECASE):
        return False
    failure = bool(re.search(r"\b(?:fail(?:ed|ure)?|error|unable|cannot|timed out|unsuccessful)\b", text, re.IGNORECASE))
    known = {item.casefold() for item in EVENT_TYPES_BY_RULE.get(rule_id, ())}
    concrete = bool(types & known)
    if rule_id in {"STO-DEEP-001", "STO-DEEP-002"} and (
        any("esx.clear." in item for item in types)
        or "restored connection" in lowered
    ):
        return False
    if rule_id == "NET-DEEP-001":
        return bool(re.search(r"linkstate|link state|link (?:is )?(?:down|up)|link flap", lowered))
    if rule_id == "NET-DEEP-002":
        return concrete and "hostconnectedevent" not in types or bool(re.search(
            r"link(?:state|\s+state)?\s*(?:is\s+)?down|network (?:disconnect|error)|packet drop|nic error", lowered
        ))
    if rule_id == "STO-DEEP-001":
        if re.search(r"\b(?:clear|cleared|exit|exited|recover|recovered|restored)\b", lowered):
            return False
        return concrete or bool(re.search(r"\b(?:apd|pdl)\b|all paths down|permanent device loss", lowered))
    if rule_id == "STO-DEEP-002":
        return concrete or bool(re.search(
            r"storage path.*(?:fail|lost|dead)|path failure|device reset|storage disconnect"
            r"|nfs.*(?:lost connection|disconnect|not accessible)",
            lowered,
        ))
    if rule_id == "COMPUTE-DEEP-001":
        # TaskEvent announces many routine operations, including successful
        # migrations. Only failure-specific types or explicit failure text
        # establish the historical abnormality.
        typed_failure = bool(types & (known - {"taskevent"}))
        return typed_failure or failure and (bool(re.search(r"vmotion|v motion|migrat|relocat", lowered)) or vm_power_operation(event))
    if rule_id == "COMPUTE-DEEP-002":
        return concrete or bool(re.search(r"\b(?:vm reset|vmreset|guest reset)\b", lowered))
    if rule_id == "CL-DEEP-002":
        return concrete or bool(
            re.search(r"\b(?:ha|high availability|failover)\b", lowered)
            and failure
        ) or bool(re.search(r"\bhost\b.{0,60}\b(?:failed|lost|isolated)\b", lowered))
    if rule_id == "CL-DEEP-003":
        return concrete or bool(re.search(r"\bdrs\b", lowered) and (
            failure or re.search(r"cannot satisfy|unable to satisfy|rule violation", lowered)
        ))
    if rule_id == "CL-DEEP-006":
        return failure and bool(re.search(r"maintenance|entermaintenance", lowered))
    if rule_id == "CL-DEEP-007":
        if transition:
            return transition[2] in {"red", "yellow"}
        return bool(re.search(r"alarm.{0,80}(?:triggered|activated|fired)", lowered))
    return False
