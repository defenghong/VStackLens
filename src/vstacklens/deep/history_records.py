"""Keep only the SOAP history fields that Deep uses after reading a page."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any


EVENT_REFERENCES = (
    ("entity", "entity", "ManagedEntity"), ("datacenter", "datacenter", "Datacenter"),
    ("computeResource", "computeResource", "ComputeResource"), ("host", "host", "HostSystem"),
    ("vm", "vm", "VirtualMachine"), ("ds", "datastore", "Datastore"), ("net", "network", "Network"),
    ("dvs", "dvs", "DistributedVirtualSwitch"), ("tgw", "tgw", "TransitGateway"),
)


@dataclass(slots=True)
class HistoryReference:
    _moId: str
    type_name: str | None


@dataclass(slots=True)
class HistoryArgument:
    name: str | None
    reference: HistoryReference | None


def argument_reference(argument: Any, field: str) -> Any:
    if isinstance(argument, HistoryArgument):
        return argument.reference or argument
    return getattr(argument, field, None) or argument


def _compact_argument(argument: Any, field: str) -> HistoryArgument | str | None:
    if argument is None or isinstance(argument, str):
        return argument
    direct_id = getattr(argument, "_moId", None)
    # A ManagedObject reference only has a local ID. Accessing its name or
    # other properties can make a separate vCenter call for every event.
    ref = argument if direct_id else argument_reference(argument, field)
    ref_id = (
        getattr(ref, "_moId", None) or getattr(ref, "value", None) or getattr(ref, "stable_id", None)
        or getattr(ref, "object_id", None) or getattr(ref, "entity_id", None)
    )
    reference = HistoryReference(str(ref_id), getattr(type(ref), "_wsdlName", None)) if ref_id else None
    name = None if direct_id else getattr(argument, "name", None)
    if not name and not ref_id:
        name = getattr(ref, "name", None)
    return HistoryArgument(str(name) if name else None, reference)


@dataclass(slots=True)
class CompactEvent:
    event_class: str
    key: Any
    createdTime: datetime | str | None
    fullFormattedMessage: str
    eventTypeId: str | None
    eventId: str | None
    objectId: str | None
    objectName: str | None
    objectType: type | None
    entity: HistoryArgument | str | None
    datacenter: HistoryArgument | str | None
    computeResource: HistoryArgument | str | None
    host: HistoryArgument | str | None
    vm: HistoryArgument | str | None
    ds: HistoryArgument | str | None
    net: HistoryArgument | str | None
    dvs: HistoryArgument | str | None
    tgw: HistoryArgument | str | None


def event_class(event: Any) -> str:
    return event.event_class if isinstance(event, CompactEvent) else type(event).__name__


def compact_event(event: Any) -> CompactEvent:
    return CompactEvent(
        type(event).__name__, getattr(event, "key", None),
        getattr(event, "createdTime", None) or getattr(event, "time", None),
        str(getattr(event, "fullFormattedMessage", None) or getattr(event, "message", "") or ""),
        getattr(event, "eventTypeId", None), getattr(event, "eventId", None),
        getattr(event, "objectId", None), getattr(event, "objectName", None), getattr(event, "objectType", None),
        *(_compact_argument(getattr(event, name, None), field) for name, field, _ in EVENT_REFERENCES),
    )


@dataclass(slots=True)
class CompactTask:
    key: str | None
    state: str | None
    name: str | None
    entityName: str | None
    completeTime: datetime | None
    queueTime: datetime | None
    descriptionId: str | None = None
    entity: HistoryReference | None = None
    initiator_type: str | None = None
    initiator_name: str | None = None
    error_message: str | None = None


def task_method_name(method: Any) -> str:
    if isinstance(method, str):
        return method.strip()
    info = getattr(method, "info", None)
    return str(getattr(info, "name", None) or getattr(method, "name", None) or "").strip()


def task_failure_fields(task: Any) -> dict:
    from vstacklens.application.artifact_safety import sanitize_text
    from vstacklens.deep.host_preflight import field

    if isinstance(task, CompactTask):
        values = {"initiator_type": task.initiator_type, "initiator_name": task.initiator_name, "error_message": task.error_message}
    else:
        reason = field(task, "reason")
        reason_type = str(field(type(reason), "_wsdlName") or type(reason).__name__).rsplit(".", 1)[-1].casefold().removeprefix("taskreason")
        source = {"user": "userName", "schedule": "name", "alarm": "alarmName", "system": None}
        name = field(reason, source[reason_type]) if reason_type in source and source[reason_type] else None
        fault = field(task, "error")
        error = field(fault, "localizedMessage") or field(field(fault, "fault"), "msg")
        values = {"initiator_type": reason_type if reason_type in source else None,
                  "initiator_name": sanitize_text(name) if name else None, "error_message": sanitize_text(error) if error else None}
    return {key: value for key, value in values.items() if value}


def compact_task(task: Any) -> CompactTask:
    entity = getattr(task, "entity", None)
    moid = getattr(entity, "_moId", None)
    reference = HistoryReference(str(moid), getattr(type(entity), "_wsdlName", None)) if moid else None
    state = getattr(task, "state", None)
    details = task_failure_fields(task) if str(state or "").casefold() in {"error", "failed", "failure"} else {}
    return CompactTask(
        getattr(task, "key", None), state, task_method_name(getattr(task, "name", None)),
        getattr(task, "entityName", None), getattr(task, "completeTime", None),
        getattr(task, "queueTime", None), getattr(task, "descriptionId", None), reference, **details,
    )
