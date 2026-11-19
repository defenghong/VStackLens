"""Non-inventive migration of old archive assignment evidence."""
from copy import deepcopy

from ..checks.rules import assigned_esxi_license_id
from ..model import Snapshot


def normalize_assignments(snapshot: Snapshot) -> Snapshot:
    """Do not use license usage counts as proof of an entity assignment."""
    result = deepcopy(snapshot)
    ownership = result.get("new.ownership", {})
    assignment_id = assigned_esxi_license_id(result)
    if assignment_id and not ownership.get("esxi_license_id"):
        entity_id = ownership.get("inventory_host_id")
        sources = []
        for key in ("new.esxi_license", f"host.{entity_id}.esxi_license", "vc.licenses"):
            if result.known(key):
                sources.extend(result.reads[key].sources)
        result.put("new.ownership", {**ownership, "esxi_license_id": assignment_id},
                   *result.reads["new.ownership"].sources, *sources,
                   "存档中现有的精确实体许可分配证据规范化；未推断许可使用量")
    return result
