"""Read-only SDK fakes for best-practice collection and network projection."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace as NS

from pyVmomi import vim
import pytest

from vstacklens.collection import bestpractice_inventory as inv
from vstacklens.collection.bestpractice_network import collect_network
from vstacklens.collection.collection_plan import CollectionPlan
from vstacklens.collection.pyvmomi_collector import PyVmomiCollector
from vstacklens.collection.property_snapshot import SnapshotCancelledError
from vstacklens.core.context import RunContext


def test_property_collector_traverses_inventory_and_owns_only_read_cursor():
    root=vim.Folder("root")
    h=vim.HostSystem("host-1")
    vsw=vim.dvs.VmwareDistributedVirtualSwitch("dvs-1")
    history=[]

    class Reader:
        def RetrievePropertiesEx(self,specs,options):
            s=specs[0]
            history.append("retrieve")
            assert s.objectSet[0].obj==root and s.objectSet[0].skip
            paths={t.path for t in s.objectSet[0].selectSet}
            assert {"childEntity","hostFolder","host","vm","portgroup"}<=paths
            assert all(p.pathSet==["name"] for p in s.propSet)
            return NS(objects=[NS(obj=h,missingSet=[])],token="next")

        def ContinueRetrievePropertiesEx(self,token):
            history.append("continue")
            assert token=="next"
            return NS(objects=[NS(obj=h,missingSet=[]),NS(obj=vsw,missingSet=[])],token=None)

        def CancelRetrievePropertiesEx(self,token):
            history.append(("cancel",token))

    c=PyVmomiCollector("vc.invalid","offline-user","offline-secret",443,False)
    content=NS(rootFolder=root,propertyCollector=Reader())
    refs,_=inv._discover(content,[vim.HostSystem,vim.DistributedVirtualSwitch],c)
    assert refs=={vim.HostSystem:[h],vim.DistributedVirtualSwitch:[vsw]}
    assert history==["retrieve","continue"]
    c.cancel_requested=lambda:True
    with pytest.raises(SnapshotCancelledError):
        inv._discover(content,[vim.HostSystem,vim.DistributedVirtualSwitch],c)
    assert history[-2:]==["retrieve",("cancel","next")]


def _std_team(active,standby=(),**options):
    return NS(policy="loadbalance_srcid",nicOrder=NS(activeNic=list(active),standbyNic=list(standby)),
              notifySwitches=True,rollingOrder=False, failureCriteria=NS(checkBeacon=False), **options)


def _host(name="alpha", master="host-1", mtu=9000, *, combined=True):
    switch=NS(name="vSwitch0",mtu=1500,pnic=["vmnic0","vmnic1"],
              spec=NS(policy=NS(nicTeaming=_std_team(["vmnic0"],["vmnic1"]),
                                security=NS(allowPromiscuous=False,macChanges=False,forgedTransmits=False))))
    group=NS(spec=NS(name="Mgmt",vswitchName="vSwitch0",vlanId=17,
                     policy=NS(nicTeaming=_std_team(["vmnic0"]),security=NS(macChanges=True))))
    nics=[
        NS(device="vmnic0",linkSpeed=NS(speedMb=1000),driver="igbn",driverVersion="1.0",
           firmwareVersion="2.0",mac="02:00:00:00:00:01"),
        NS(device="vmnic1",linkSpeed=None,driver="igbn",driverVersion=None,firmwareVersion=None,mac="02:00:00:00:00:02"),
    ]
    vmks=[NS(device=f"vmk{i}",portgroup="Mgmt",
             spec=NS(portgroup="Mgmt",mtu=mtu,netStackInstanceKey="defaultTcpipStack",
                     ip=NS(ipAddress=f"192.0.2.{10+i}",subnetMask="255.255.255.0",dhcp=i==0)))
          for i in range(2)]
    selected=[NS(nicType="management",selectedVnic=["key-vim.host.VirtualNic-vmk0"]),
              NS(nicType="vsan",selectedVnic=["key-vim.host.VirtualNic-vmk0" if combined else "vmk1"]),
              NS(nicType="vsanWitness",selectedVnic=["vmk1"])]
    storage=NS(hostBusAdapter=[],scsiLun=[NS(key="lun-a",canonicalName="naa.A"),NS(key="lun-b",canonicalName="naa.B")],
               multipathInfo=NS(lun=[
                   NS(lun="lun-a",policy=NS(policy="VMW_PSP_RR"),path=[NS(pathState="active"),NS(pathState="active")]),
                   NS(lun="lun-b",policy=NS(policy="VMW_PSP_FIXED"),path=[NS(pathState="dead")]),
               ]))
    network=NS(vswitch=[switch],portgroup=[group],pnic=nics,proxySwitch=[],vnic=vmks,
               ipV6Enabled=False,ipRouteConfig=NS(defaultGateway="192.0.2.1"),
               netStackInstance=[NS(key="defaultTcpipStack",ipRouteConfig=NS(defaultGateway="192.0.2.1"))],
               dnsConfig=NS(address=["192.0.2.53"],dhcp=False,hostName=name,domainName="demo.invalid"))
    config=NS(network=network,virtualNicManagerInfo=NS(netConfig=selected),storageDevice=storage,
              product=NS(version="8.0.3",build="000012345"),option=[],
              lockdownMode="lockdownDisabled",powerSystemInfo=NS(currentPolicy=NS(shortName="High Performance",key=1)),
              dateTimeInfo=NS(ntpConfig=NS(server=["ntp1.demo.invalid","ntp2.demo.invalid"])),
              service=NS(service=[NS(key="ntpd",running=True,policy="on"),NS(key="TSM",running=False,policy="off")]),
              vsanHostConfig=NS(storageInfo=NS(diskMapping=[NS(nonSsd=[NS(ssd=True)])])))
    return NS(_moId=master,name=name,config=config,runtime=NS(connectionState="connected"))


def _network(host, **kwargs):
    c=PyVmomiCollector("vc.invalid","offline","secret-part",443,False)
    default={"distributed_switches":{},"distributed_groups":{},"vm_ports":set(),"nfs_mounts":(),
             "inventory_complete":True,"all_flash":True}
    return collect_network(c,host,**{**default,**kwargs})


def test_standard_portgroup_effective_policy_and_vmk_identity():
    facts, notes=_network(_host(),vm_ports={(("standard","vSwitch0"),"Mgmt")})
    sw=facts["switches"][0]
    assert sw["teaming"]["standby"]==["vmnic1"] and sw["teaming"]["failback"] is True
    pg=facts["ports"][0]
    assert pg["management"] and pg["vsan"] and pg["vm_traffic"]
    assert pg["usable_count"]==1 and pg["standby"]==[]
    assert pg["security"]=={"promiscuous":False,"mac_changes":True,"forged_transmits":False}
    a,b=facts["vmks"]
    assert a["mtu"]==9000 and a["switch_mtu"]==1500
    assert a["services"]==["management","vsan"]
    assert a["gateway"]=="192.0.2.1" and a["dhcp"] and a["ipv6_enabled"] is False
    assert b["services"]==["vsanWitness"] and b["vsan_data"] is False
    assert facts["subnet_pairs"][0]["same_subnet"] is True
    assert facts["uplinks"][0]["in_use"] and facts["uplinks"][0]["vsan"]
    assert facts["pnics"][0]["driver_version"]=="1.0" and facts["pnics"][0]["mac"]=="02:00:00:00:00:01"
    assert facts["pnics"][1]["link"]=="down" and facts["pnics"][1]["firmware"] is None
    assert any("固件" in n for n in notes)


def test_dvs_vlan_kinds_and_per_field_policy_inheritance():
    host=_host()
    net=host.config.network
    net.proxySwitch=[NS(dvsUuid="dvs-1",dvsName="业务 vDS",pnic=["vmnic0","vmnic1"],
                        uplinkPort=[NS(key="p0",value="Uplink 1"),NS(key="p1",value="Uplink 2")],
                        spec=NS(backing=NS(pnicSpec=[NS(pnicDevice="vmnic0",uplinkPortKey="p0"),
                                                    NS(pnicDevice="vmnic1",uplinkPortKey="p1")])))]
    team=NS(inherited=False,policy=NS(value="loadbalance_loadbased",inherited=False),
            notifySwitches=NS(value=True,inherited=False),rollingOrder=NS(value=False,inherited=False),
            uplinkPortOrder=NS(activeUplinkPort=["Uplink 1"],standbyUplinkPort=["Uplink 2"]))
    security=NS(allowPromiscuous=NS(value=False,inherited=False),macChanges=NS(value=False,inherited=False),
                forgedTransmits=NS(value=False,inherited=False))
    cfg=NS(name="业务 vDS",maxMtu=9000,productInfo=NS(version="8.0.0"),lacpGroupConfig=[NS(name="LAG",uplinkPortKey=["p0","p1"])],
           uplinkPortPolicy=NS(uplinkPortName=["Uplink 1","Uplink 2"]),
           defaultPortConfig=NS(uplinkTeamingPolicy=team,securityPolicy=security,vlan=NS(vlanId=21)))
    groups=[
        NS(_moId="pg-1",name="业务单 VLAN",key="pg-1",config=NS(defaultPortConfig=NS(
            vlan=NS(inherited=True),uplinkTeamingPolicy=NS(inherited=False,notifySwitches=NS(value=False,inherited=False)),
            securityPolicy=NS(macChanges=NS(value=True,inherited=False))))),
        NS(_moId="pg-2",name="中继",key="pg-2",config=NS(defaultPortConfig=NS(vlan=NS(vlanId=[NS(start=1,end=30)])))),
        NS(_moId="pg-3",name="私有 VLAN",key="pg-3",config=NS(defaultPortConfig=NS(vlan=NS(pvlanId=201)))),
        NS(_moId="pg-4",name="聚合业务",key="pg-4",config=NS(defaultPortConfig=NS(
            uplinkTeamingPolicy=NS(uplinkPortOrder=NS(activeUplinkPort=["LAG"],standbyUplinkPort=[]))))),
    ]
    facts,_=_network(host,distributed_switches={"dvs-1":NS(config=cfg)},distributed_groups={"dvs-1":groups})
    switch=next(s for s in facts["switches"] if s["type"]=="distributed")
    assert switch["lacp_enabled"] is True and switch["version"]=="8.0.0" and switch["max_mtu"]==9000
    rows={p["name"]:p for p in facts["ports"]}
    default=rows["业务单 VLAN"]
    assert default["vlan"]=={"type":"vlan","id":21}
    assert default["policy"]=="loadbalance_loadbased"
    assert default["active"]==["vmnic0"] and default["standby"]==["vmnic1"]
    assert default["notify_switches"] is False and default["mac_changes"] is True
    assert rows["中继"]["vlan"]=={"type":"trunk","ranges":[[1,30]]}
    assert rows["私有 VLAN"]["vlan"]=={"type":"pvlan","id":201}
    assert rows["聚合业务"]["active"]==["vmnic0","vmnic1"] and rows["聚合业务"]["usable_count"]==2


def test_per_lun_counts_are_not_host_aggregate():
    rows,dead=inv._luns(_host().config)
    assert dead==1
    assert [(r["label"],r["psp"],r["path_count"],r["active_paths"]) for r in rows]==[
        ("naa.A","VMW_PSP_RR",2,2),("naa.B","VMW_PSP_FIXED",1,0)]


def test_sdk_branch_is_gated_by_plan_and_disconnects(tmp_path,monkeypatch):
    from pyVim import connect
    host=_host()
    calls=[]
    content=NS(about=NS(apiType="VirtualCenter",name="模拟节点",version="8.0.3",instanceUuid="offline-id"))
    session=NS(RetrieveContent=lambda:content)
    monkeypatch.setattr(connect,"SmartConnect",lambda **_:session)
    monkeypatch.setattr(connect,"Disconnect",lambda item:calls.append(item))

    def discovery(content, types, collector):
        assert "viewManager" not in vars(content)
        return {t:[host] if t is vim.HostSystem else [] for t in types},0

    monkeypatch.setattr(inv,"_discover",discovery)
    ctx=RunContext("offline","cus","site","env",tmp_path/"unused")
    progress=[]
    collector=PyVmomiCollector("vc.invalid","offline","fixture-secret",443,False)
    plan=CollectionPlan(properties={"HostSystem":{"bp_host_storage"}},plugin_sources={"bestpractice"})
    observed=inv.snapshot_paths(plan,vim)
    assert vim.VirtualMachine not in observed and vim.DistributedVirtualSwitch not in observed
    assert observed[vim.HostSystem]==("config","runtime")
    only_luns=collector.collect(ctx,plan,lambda s,p:progress.append((s,p)))
    assert only_luns["collection_status"]=="collected"
    facts=only_luns["objects"][1]["properties"]
    assert len(facts["bp_luns"])==2 and "bp_network" not in facts and "ntp_servers" not in facts
    plan=CollectionPlan(properties={"HostSystem":{"bp_network","bp_host_config"}},plugin_sources={"bestpractice"})
    expanded=collector.collect(ctx,plan)
    assert expanded["collection_status"]=="degraded"
    facts=expanded["objects"][1]["properties"]
    assert facts["bp_network"]["vmks"][0]["services"]==["management","vsan"]
    assert facts["ntp_servers"]==["ntp1.demo.invalid","ntp2.demo.invalid"] and facts["dns_count"]==1
    assert calls==[session,session] and not ctx.db_path.exists()
