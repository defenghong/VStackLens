"""Captured VM ownership used only for product-defined resource applicability."""
import re


RESOURCE_RULE_IDS = frozenset({'VSL-VM-010', 'VSL-VM-011'})
ROLE_FIELDS = ('product_role', 'appliance_role', 'system_vm_role', 'product_type', 'product_name')


def compact(value):
    return re.sub(r'[\s_-]+', '', str(value or '').casefold())


def nsx_manager_asset_keys(rows):
    explicit, conventional = set(), []
    for row in rows:
        key = (str(row.get('object_type') or 'VirtualMachine'), str(row.get('object_key') or ''))
        if not key[1]:
            continue
        props = row.get('properties') or {}
        marked = [str(props.get(field)).strip() for field in ROLE_FIELDS if props.get(field)]
        roles = [compact(value) for value in marked]
        manager = any(value in {'nsxmanager', 'nsxtmanager'} for value in roles)
        manager = manager or ('manager' in roles and any(value in {'nsx', 'nsxt'} for value in roles))
        if manager:
            explicit.add(key)
        if compact(row.get('object_name')) in {'nsxmanager', 'nsxtmanager'}:
            conventional.append((key, bool(marked) and not manager))
    if len(conventional) == 1 and not conventional[0][1]:
        explicit.add(conventional[0][0])
    return explicit


def avi_service_engine_evidence(name, props):
    identity = props.get('vm_identity') or {}
    marked = [str(props.get(field)).strip() for field in ROLE_FIELDS if props.get(field)]
    if any(compact(value) in {'aviserviceengine', 'avise', 'nsxalbserviceengine'} for value in marked):
        return {'role': 'avi_service_engine', 'source': 'captured_product_role'}
    if identity.get('annotation_role') == 'avi_service_engine':
        return {'role': 'avi_service_engine', 'source': 'captured_annotation_role'}
    owner = str(identity.get('managed_by_extension') or '')
    owner_type = str(identity.get('managed_by_type') or '')
    products = identity.get('vapp_products') or []
    signals = [owner + ' ' + owner_type,
               *[str(row.get('vendor') or '') + ' ' + str(row.get('name') or '') for row in products]]
    for value in signals:
        value = compact(value)
        if ('avi' in value or 'nsxadvancedloadbalancer' in value) and 'serviceengine' in value:
            return {'role': 'avi_service_engine', 'source': 'captured_ownership'}
    if marked or owner or owner_type or products:
        return None
    if str(name or '').casefold().startswith('avi-se-'):
        return {'role': 'avi_service_engine', 'source': 'name_prefix_fallback'}
    return None


def resource_role_evidence(row, nsx_keys):
    props = row.get('properties') or {}
    if props.get('is_system_vm') is True:
        return {'role': 'system_vm', 'source': 'captured_is_system_vm'}
    key = (str(row.get('object_type') or 'VirtualMachine'), str(row.get('object_key') or ''))
    if key in nsx_keys:
        return {'role': 'nsx_manager', 'source': 'existing_manager_identification'}
    return avi_service_engine_evidence(row.get('object_name'), props)


_UNREAD_CONFIG = object()


def capture_vm_identity(vm, *, config=_UNREAD_CONFIG):
    def field(value, name, default=None):
        try:
            return value.get(name, default) if isinstance(value, dict) else getattr(value, name, default)
        except Exception:
            return default
    if config is _UNREAD_CONFIG:
        config = field(vm, 'config')
    managed = field(config, 'managedBy')
    products = field(field(config, 'vAppConfig'), 'product', []) or []
    annotation = str(field(config, 'annotation', '') or '')
    annotation_role = 'avi_service_engine' if re.search(r'avi.*service[ _-]*engine', annotation, re.I) else None
    return {'managed_by_extension': str(field(managed, 'extensionKey', '') or ''),
            'managed_by_type': str(field(managed, 'type', '') or ''),
            'vapp_products': [{'name': str(field(product, 'name', '') or ''),
                               'vendor': str(field(product, 'vendor', '') or '')} for product in products],
            'annotation_role': annotation_role}
