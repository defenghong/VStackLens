from copy import deepcopy
from datetime import date, datetime, timezone
from pathlib import Path
from types import SimpleNamespace as N
import json

from vstacklens.application.home_view import build_from_records, cluster_memory, config_issue_text, predict, version_attention
from vstacklens.application.report_names import report_name, preview_title
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector

ROOT=Path(__file__).resolve().parents[1]


def records():
    c={'object_type':'ClusterComputeResource','object_name':'集群甲','object_key':'c','path':'dc / 集群甲','properties':{'ha_enabled':True,'maintenance_hosts':[]}}
    hs=[{'object_type':'HostSystem','object_name':f'h{i}','object_key':f'h{i}','path':f'dc / 集群甲 / h{i}','properties':{
         'asset_location':'dc / 集群甲','host_memory_bytes':128*1024**3,'host_in_maintenance_mode':False,'connection_state':'connected',
         'memory_usage_avg':60,'cpu_usage_avg':25,'host_cpu_cores':16,'host_cpu_mhz':2000,'esxi_version':'8.0.3',
         'esxi_build':str(i),'host_model':'同型号','host_bios_version':str(i),'host_config_issues':[]}} for i in range(2)]
    return [c,*hs]


def test_home_memory_n_minus_one_and_versions_have_no_rule_side_effects():
    original=records();copy=deepcopy(original)
    model=build_from_records(original,caliber={'counts':{'P1':0,'P2':0,'P3':0},'categories':[]})
    mem=model['clusters'][0]['memory']
    assert mem['percent']==60 and mem['failure_percent']==120
    assert model['cpu']['percent']==25
    assert model['attention'][0]['kind']=='容量'
    assert any(a['kind']=='版本' for a in model['attention'])
    assert model['caliber']['counts']=={'P1':0,'P2':0,'P3':0} and original==copy


def test_unknown_capacity_or_usage_is_not_zero_or_normal():
    values=records();values[1]['properties']['host_memory_bytes']=None
    model=build_from_records(values)
    assert model['memory']['percent'] is None
    assert model['clusters'][0]['memory']['failure_percent'] is None
    assert not any(a['kind']=='容量' for a in model['attention'])


def test_early_snapshot_hides_identity_columns_and_keeps_raw_trend_points():
    raw=json.loads((ROOT/'tests/fixtures/inventory_fail.json').read_text(encoding='utf-8'))
    points=[{'timestamp':'2026-10-01T00:00:00Z','early':True,'clusters':{},'stores':{},'vm_count':2}]
    model=build_from_records(raw['objects'],trends=points)
    assert not any(model['visible_host_columns'].get(k) for k in ('host_model','esxi_build','host_bios_version','host_uptime_seconds'))
    assert model['trends']==points


def test_config_issues_translate_known_types_only():
    assert config_issue_text({'type':'HostNoRedundantManagementNetworkEvent'})['short']=='管理网络无冗余'
    assert '1 个' in config_issue_text({'type':'com.vmware.vc.HA.HeartbeatDatastoreNotSufficient'},1)['text']
    assert config_issue_text({'type':'UnknownNativeEvent','message':'raw English'}) is None
    assert not config_issue_text({'type':'HostIsolationIpPingFailedEvent'})['home']


def test_bios_comparison_is_scoped_to_identical_models():
    hs=records()[1:];hs[1]['properties']['host_model']='另一型号';hs[1]['properties']['esxi_build']='0'
    assert version_attention('集群甲',hs) is None


def test_forecast_needs_real_span_and_points_and_preserves_thresholds():
    now=datetime(2026,11,4,tzinfo=timezone.utc)
    points=[{'timestamp':'2026-09-01T00:00:00Z','value':50},{'timestamp':'2026-09-15T00:00:00Z','value':60},{'timestamp':'2026-10-01T00:00:00Z','value':70}]
    assert predict(points[:2],90,now=now) is None
    assert predict(points,90,now=now)['days'] is not None
    flat=[dict(p,value=50) for p in points]
    assert predict(flat,75,now=now)['text']=='按目前增速 2 年内不到 75%'


def test_report_names_use_one_sequence_policy_and_do_not_use_ids():
    when = datetime(2026, 11, 4, 15, 50)
    first = report_name("客户甲", "生产环境", now=when)
    assert first == "客户甲虚拟化巡检-生产环境-20261104-1550"
    assert report_name("", "生产环境", now=when) == "虚拟化巡检报告-生产环境-20261104-1550"
    assert preview_title("客户甲", "生产环境", [first], now=when) == first + "-2"


def test_host_identity_uses_recorded_sdk_fields_with_serial_fallback():
    class ClusterComputeResource:
        name='集群甲'
    host=N(config=N(product=N(version='8.0.3',build='42',fullName='ESXi')),summary=N(hardware=N(vendor='Vendor',model='Model',cpuModel='CPU',numCpuPkgs=2,numCpuCores=16,numCpuThreads=32,cpuMhz=2000,memorySize=128*1024**3),quickStats=N(uptime=86400)),hardware=N(systemInfo=N(serialNumber='',otherIdentifyingInfo=[N(identifierType=N(key='ServiceTag'),identifierValue='SIMULATED')]),biosInfo=N(biosVersion='2.1')),runtime=N(bootTime=datetime(2026,10,1),inMaintenanceMode=False),parent=ClusterComputeResource())
    p=PyVmomiCollector._host_identity_fields(host)
    assert p['host_serial_number']=='SIMULATED' and p['host_cluster_name']=='集群甲'
    assert p['host_boot_time'].endswith('+00:00')
    assert all(v is None for v in PyVmomiCollector._host_identity_fields(N()).values())

def test_new_desktop_fields_do_not_change_customer_inventory_projection():
    from vstacklens.inventory.desktop_fields import report_properties
    original={'esxi_version':'old already recorded','host_model':'Existing'}
    assert report_properties(original)==original
    marked={'connection_state':'connected','esxi_version':'8.0.3','_desktop_enrichment_fields':['esxi_version']}
    assert report_properties(marked)=={'connection_state':'connected'}
    assert marked['esxi_version']=='8.0.3'
