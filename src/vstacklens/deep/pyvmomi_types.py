"""Opaque reference definitions and scoped history SOAP compatibility."""
from __future__ import annotations

import re
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock


_registry_lock = Lock()
_history_meta = ContextVar("deep_history_decode_meta", default=None)
_recoverable_name = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,127}")
_key_name = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,127}")
_installed = False
_registered = set()


def register_reference_types(name: str = "ContentLibrary", *, reference_base=None) -> bool:
    from pyVmomi import VmomiSupport, vim

    if not _recoverable_name.fullmatch(name):
        return False
    with _registry_lock:
        try:
            VmomiSupport.GetWsdlType("urn:vim25", name)
            return True
        except KeyError:
            if len(_registered) >= 128:
                return False
            parent = reference_base if reference_base and reference_base.__name__.startswith("vim.") else vim.ManagedEntity
            if not issubclass(parent, VmomiSupport.ManagedObject):
                return False
            VmomiSupport.CreateManagedType(
                f"vim.{name}", name, parent.__name__, parent._version, [], [],
            )
            _registered.add(name)
            return True


def _key_error_name(error: KeyError) -> str | None:
    arg = error.args[0] if error.args else None
    if isinstance(arg, tuple) and len(arg) == 2:
        arg = arg[1]
    return arg if isinstance(arg, str) and _key_name.fullmatch(arg) else None


def record_decode_name(meta: dict, error: KeyError) -> str | None:
    if name := _key_error_name(error):
        values = meta.setdefault("unknown_decode_names", {})
        values[name] = values.get(name, 0) + 1
    return name


def _reference_base(trace):
    from pyVmomi import VmomiSupport

    while trace is not None:
        frame = trace.tb_frame
        if frame.f_code.co_name == "StartElementHandler" and frame.f_globals.get("__name__") == "pyVmomi.SoapAdapter":
            base = frame.f_locals.get("objType")
            if isinstance(base, type) and issubclass(base, VmomiSupport.ManagedObject):
                return base
        trace = trace.tb_next
    return None


def _recover_element(decoder, reader, meta, tag, attributes):
    try:
        return reader(tag, attributes)
    except KeyError as exc:
        reference_type = attributes.get("type")
        if not reference_type or not (base := _reference_base(exc.__traceback__)):
            raise
        namespace, name = decoder.GetNSAndWsdlname(reference_type)
        if namespace != "urn:vim25" or _key_error_name(exc) != name:
            raise
        try:
            registered = register_reference_types(name, reference_base=base)
        except (TypeError, KeyError, ValueError, AttributeError):
            registered = False
        if not registered:
            raise
        # The failed lookup occurs before the decoder pushes this element.
        # Retry the same element in the original response, before the page
        # leaves the parser. No second request or cursor movement is needed.
        result = reader(tag, attributes)
        record_decode_name(meta, exc)
        recovered = meta.setdefault("registered_reference_types", [])
        if name not in recovered:
            recovered.append(name)
        return result


def _install_history_decoder() -> None:
    from pyVmomi import SoapAdapter

    global _installed
    with _registry_lock:
        if _installed:
            return
        base = SoapAdapter.SoapResponseDeserializer

        class HistoryResponseDeserializer(base):
            def __init__(self, stub):
                super().__init__(stub)
                if (meta := _history_meta.get()) is not None:
                    decoder = self.deser
                    reader = decoder.StartElementHandler
                    decoder.StartElementHandler = lambda tag, attrs: _recover_element(decoder, reader, meta, tag, attrs)

        SoapAdapter.SoapResponseDeserializer = HistoryResponseDeserializer
        _installed = True


@contextmanager
def recover_history_references(meta: dict):
    _install_history_decoder()
    token = _history_meta.set(meta)
    try:
        yield
    finally:
        _history_meta.reset(token)
