"""Group independently read aliases while retaining each target's evidence."""
from collections import defaultdict


def cluster_identity(module):
    product = module.get("product")
    customer = module.get("customer_id")
    cluster = (module.get("coverage") or {}).get("device_cluster_id")
    if product not in {"nsx", "avi"} or not all(isinstance(value, str) and value.strip()
                                                for value in (customer, cluster)):
        return None
    tenant = ""
    if product == "avi":
        tenant = (module.get("target_identity") or {}).get("tenant_uuid")
        if not isinstance(tenant, str) or not tenant.strip():
            return None
    return customer, product, cluster.strip().lower(), tenant


def cluster_groups(modules):
    groups = defaultdict(list)
    for module in modules:
        identity = cluster_identity(module)
        scope = ((module.get("coverage") or {}).get("inspection_scope") or {}).get("id")
        key = (*identity, scope) if identity else (module.get("target_id"),)
        groups[key].append(module)
    return list(groups.values())
