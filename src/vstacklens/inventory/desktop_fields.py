"""Fields introduced for desktop overview; preserve existing customer-report scope."""
DESKTOP_FIELDS = frozenset(('esxi_version','esxi_build','esxi_full_name','host_vendor','host_model',
    'host_serial_number','host_bios_version','host_cpu_model','host_cpu_packages','host_cpu_cores',
    'host_cpu_threads','host_cpu_mhz','host_memory_bytes','host_boot_time','host_uptime_seconds',
    'host_in_maintenance_mode','host_cluster_name','host_config_issues','cluster_config_issues',
    'vm_memory_configured_mb'))
MARKER = '_desktop_enrichment_fields'


def report_properties(properties):
    """Only explicitly tagged new keys are withheld; old observations stay intact."""
    values = dict(properties)
    introduced = values.pop(MARKER, [])
    if isinstance(introduced, list):
        for key in introduced:
            if key in DESKTOP_FIELDS:
                values.pop(key, None)
    return values