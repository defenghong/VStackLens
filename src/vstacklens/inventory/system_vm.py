"""Shared system-VM evidence for ordinary and Deep inspection."""
from __future__ import annotations

from ipaddress import ip_address
import re
from typing import NamedTuple

from vstacklens.inventory.vm_roles import avi_service_engine_evidence

SYSTEM_VM_EXTENSIONS = {
    "com.vmware.vim.eam": "vmware_eam_managed",
    "com.vmware.wcp": "vmware_supervisor_managed",
    "com.vmware.vcenter.wcp": "vmware_supervisor_managed",
    "com.vmware.nsx": "vmware_nsx_managed",
    "com.vmware.vshieldmanager": "vmware_nsx_managed",
    "com.vmware.avi": "avi_managed",
    "com.avinetworks": "avi_managed",
    "com.avi": "avi_managed",
}
_VMWARE_VENDORS = {"vmware", "vmwareinc", "vmwareincorporated", "vmwarebybroadcom"}
_AVI_VENDORS = {"avinetworks", "avinetworksinc", "avinetworksincorporated"}
_VCLS_NAME = re.compile(r"^vCLS(?:-|$|\s+\(\d+\)$)|^VMware\s+vCLS(?:-|$|\s)", re.I)
_VCLS_STRICT = re.compile(r"(?:VMware\s+)?vCLS(?:-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|\s+\(\d+\))", re.I)
_SUPERVISOR_NAME = re.compile(r"^SupervisorControlPlaneVM(?:$|[-_.\s(])", re.I)
_NSX_PRODUCTS = {"nsx manager", "nsx-t manager", "nsx edge", "nsx-t edge"}


class SystemVmIdentity(NamedTuple):
    recognized: bool
    role: str | None
    reason: str | None


def network_identity(value) -> str:
    if not isinstance(value, str):
        return ""
    value = value.strip().rstrip(".").casefold()
    try:
        return str(ip_address(value.strip("[]")))
    except ValueError:
        return value


def classify_system_vm(name, identity, *, vcenter_addresses=()):
    name = str(name or "").strip()
    extension = str(identity.get("managed_by_extension") or "").strip().casefold()
    managed_type = str(identity.get("managed_by_type") or "").strip().casefold()
    if managed_type == "vcls-entity":
        return SystemVmIdentity(True, "vcls", "vcls_managed_type")
    products = [item for item in identity.get("vapp_products") or [] if isinstance(item, dict)]
    avi = avi_service_engine_evidence(name, {"vm_identity": {**identity, "vapp_products": products}})

    for key, reason in SYSTEM_VM_EXTENSIONS.items():
        if extension != key and not extension.startswith(key + "."):
            continue
        if reason == "vmware_eam_managed":
            role = "vcls" if _VCLS_NAME.search(name) else "eam_agent"
            if _SUPERVISOR_NAME.search(name):
                role = "supervisor_control_plane"
        elif reason == "vmware_supervisor_managed":
            role = "supervisor_control_plane"
            if managed_type == "virtualmachine" and not _SUPERVISOR_NAME.search(name):
                role = "vks_node"
        elif reason == "vmware_nsx_managed":
            role = "nsx_appliance"
        else:
            role = "avi_service_engine" if avi else "avi_appliance"
        return SystemVmIdentity(True, role, reason)
    if avi:
        return SystemVmIdentity(True, "avi_service_engine", f"avi_service_engine_{avi['source']}")

    for product in products:
        title = " ".join(str(product.get("name") or "").casefold().split())
        product_name = title.removeprefix("vmware ")
        vendor = re.sub(r"[^a-z0-9]+", "", str(product.get("vendor") or "").casefold())
        vmware_vendor = vendor in _VMWARE_VENDORS
        if vmware_vendor and product_name == "nsx-unified-appliance":
            return SystemVmIdentity(True, "nsx_manager", "nsx_unified_vapp_product")
        if ((title.startswith("vmware ") or vmware_vendor) and product_name in _NSX_PRODUCTS) or (vmware_vendor and "nsx" in title):
            role = "nsx_edge" if "edge" in title else "nsx_manager"
            reason = "vmware_system_vapp_product" if product_name in _NSX_PRODUCTS else "nsx_vapp_product"
            return SystemVmIdentity(True, role, reason)
        if vendor in _AVI_VENDORS:
            role = "avi_controller" if "controller" in title else "avi_appliance"
            return SystemVmIdentity(True, role, "avi_controller_vapp_product")
        if not vendor and product_name == "avi cloud controller":
            return SystemVmIdentity(True, "avi_controller", "avi_controller_vapp_product")
        if vmware_vendor or title.startswith("vmware "):
            if product_name == "vsphere cluster services":
                return SystemVmIdentity(True, "vcls", "vmware_system_vapp_product")
            if product_name in {"supervisor control plane", "vsphere with tanzu supervisor control plane"}:
                return SystemVmIdentity(True, "supervisor_control_plane", "vmware_system_vapp_product")

    endpoints = {address for value in vcenter_addresses if (address := network_identity(value))}
    guest_addresses = {network_identity(identity.get(key)) for key in ("guest_ip", "guest_hostname")}
    if endpoints & guest_addresses:
        return SystemVmIdentity(True, "vcsa", "vcenter_guest_address")
    if _VCLS_STRICT.fullmatch(name):
        return SystemVmIdentity(True, "vcls", "vcls_name_fallback")
    if not (extension or managed_type or products):
        if _VCLS_NAME.search(name):
            return SystemVmIdentity(True, "vcls", "vcls_name_fallback")
        if _SUPERVISOR_NAME.search(name):
            return SystemVmIdentity(True, "supervisor_control_plane", "supervisor_name_fallback")
    return SystemVmIdentity(False, None, None)
