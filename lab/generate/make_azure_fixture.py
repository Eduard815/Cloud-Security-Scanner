"""Demo azure-resource-graph fixture (lab level L0, E2): a fictitious subscription
recorded as Azure Resource Graph returns it for the collector's projected queries
(internal/collect/azure/collector.go). The Go mapper of the live collector turns
these rows into records, so DEMO exercises the same code as LIVE minus the network.

Subscription 00000000-0000-4000-8000-0000000000e2 is fictitious; no real resource
is described and nothing was ever created in Azure. Run: python lab/generate/make_azure_fixture.py
"""
import json, os

OUT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "azure", "demo-subscription.json")
SUB = "00000000-0000-4000-8000-0000000000e2"
LOC = "westeurope"
AT = "2026-12-14T09:00:00Z"

def rid(rg, typ, name):
    return f"/subscriptions/{SUB}/resourceGroups/{rg}/providers/{typ}/{name}"

def row(rg, typ, name, tags, **cols):
    r = {"id": rid(rg, typ, name), "name": name, "type": typ.lower(), "location": LOC,
         "resourceGroup": rg, "subscriptionId": SUB, "tags": tags}
    r.update(cols)
    return r

ST = "Microsoft.Storage/storageAccounts"
storage = [
    # Declared private and sensitive, but anonymous blob access and all networks allowed; shared key unset (= allowed).
    row("rg-data", ST, "cspmlabdata", {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive", "cspm:criticality": "critical"},
        allowBlobPublicAccess=True, supportsHttpsTrafficOnly=True, minimumTlsVersion="TLS1_2",
        publicNetworkAccess="Enabled", defaultAction="Allow", allowSharedKeyAccess=None),
    # Declared public static website: public blobs are intended; TLS version unset (interpreted as TLS 1.0).
    row("rg-web", ST, "cspmlabweb", {"owner": "web-team", "cspm:visibility": "public"},
        allowBlobPublicAccess=True, supportsHttpsTrafficOnly=True, minimumTlsVersion=None,
        publicNetworkAccess="Enabled", defaultAction="Allow", allowSharedKeyAccess=False),
    # Old account: allowBlobPublicAccess never set (UNKNOWN), HTTP allowed, TLS 1.0.
    row("rg-legacy", ST, "cspmlablegacy", {"owner": "platform"},
        allowBlobPublicAccess=None, supportsHttpsTrafficOnly=False, minimumTlsVersion="TLS1_0",
        publicNetworkAccess="Disabled", defaultAction="Deny", allowSharedKeyAccess=True),
    # Hardened account.
    row("rg-data", ST, "cspmlabsecure", {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive"},
        allowBlobPublicAccess=False, supportsHttpsTrafficOnly=True, minimumTlsVersion="TLS1_2",
        publicNetworkAccess="Disabled", defaultAction="Deny", allowSharedKeyAccess=False),
]

VNET = f"/subscriptions/{SUB}/resourceGroups/rg-net/providers/Microsoft.Network/virtualNetworks/lab-vnet/subnets"
def srule(name, prio, src, ports, proto="Tcp", access="Allow", direction="Inbound"):
    p = {"priority": prio, "protocol": proto, "access": access, "direction": direction, "sourcePortRange": "*",
         "description": "fictitious rule"}
    if isinstance(src, list): p["sourceAddressPrefixes"] = src
    else: p["sourceAddressPrefix"] = src
    if isinstance(ports, list): p["destinationPortRanges"] = ports
    else: p["destinationPortRange"] = ports
    return {"name": name, "id": "/x/securityRules/" + name, "properties": p}

NSG = "Microsoft.Network/networkSecurityGroups"
nsgs = [
    row("rg-net", NSG, "web-nsg", {"owner": "net-team"},
        securityRules=[srule("https", 100, "Internet", "443"), srule("ssh-anywhere", 110, "*", "22")],
        subnets=[{"id": VNET + "/web"}]),
    row("rg-net", NSG, "admin-nsg", {"owner": "net-team"},
        securityRules=[srule("allow-all", 100, "0.0.0.0/0", "*", proto="*")], subnets=[]),
    row("rg-net", NSG, "db-nsg", {"owner": "net-team"},
        securityRules=[srule("postgres-from-vnet", 100, "10.0.0.0/16", "5432"), srule("deny-rest", 4000, "*", "*", proto="*", access="Deny")],
        subnets=[{"id": VNET + "/db"}]),
]

NIC = "Microsoft.Network/networkInterfaces"
VMT = "Microsoft.Compute/virtualMachines"
def nic(rg, name, vm, subnet, public, nsg=""):
    cfg = {"name": "ipconfig1", "properties": {"privateIPAddress": "10.0.0.10", "subnet": {"id": VNET + "/" + subnet}}}
    if public:
        cfg["properties"]["publicIPAddress"] = {"id": rid(rg, "Microsoft.Network/publicIPAddresses", name + "-pip")}
    return row(rg, NIC, name, {"owner": "app-team"}, vmId=rid(rg, VMT, vm), nsgId=nsg, ipConfigurations=[cfg])

nics = [
    nic("rg-app", "web-vm-nic", "web-vm", "web", True),
    nic("rg-app", "jump-vm-nic", "jump-vm", "mgmt", True, nsg=rid("rg-net", NSG, "admin-nsg")),
    nic("rg-app", "db-vm-nic", "db-vm", "db", False),
]

def vm(rg, name, tags, os_type, no_pw, enc, nic_ids):
    return row(rg, VMT, name, tags, osType=os_type, disablePasswordAuthentication=no_pw, encryptionAtHost=enc,
               nics=[{"id": i} for i in nic_ids])

vms = [
    vm("rg-app", "web-vm", {"owner": "web-team", "cspm:visibility": "public"}, "Linux", True, None, [rid("rg-app", NIC, "web-vm-nic")]),
    vm("rg-app", "jump-vm", {"owner": "ops", "cspm:visibility": "private"}, "Linux", False, True, [rid("rg-app", NIC, "jump-vm-nic")]),
    vm("rg-app", "db-vm", {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive"}, "Linux", True, True, [rid("rg-app", NIC, "db-vm-nic")]),
    # Its NIC lives in a resource group outside the recorded results: exposure is UNKNOWN, not "no public IP".
    vm("rg-build", "win-build", {"owner": "ci", "cspm:visibility": "private"}, "Windows", None, None, [rid("rg-build-net", NIC, "win-build-nic")]),
]

# Coverage extension C1 (ADR-0011): one weak and one hardened resource each.
KVT, SQLT, WEBT = "Microsoft.KeyVault/vaults", "Microsoft.Sql/servers", "Microsoft.Web/sites"
vaults = [
    # Purge protection never enabled (absent), open to all networks.
    row("rg-data", KVT, "cspm-lab-kv", {"owner": "data-team", "cspm:visibility": "private"},
        enablePurgeProtection=None, publicNetworkAccess="Enabled", defaultAction="Allow"),
    row("rg-data", KVT, "cspm-lab-kv-secure", {"owner": "data-team", "cspm:visibility": "private"},
        enablePurgeProtection=True, publicNetworkAccess="Disabled", defaultAction="Deny"),
]
sqls = [
    # Public endpoint on, TLS 1.0 accepted.
    row("rg-data", SQLT, "cspm-lab-sql", {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive"},
        publicNetworkAccess="Enabled", minimalTlsVersion="1.0"),
    # Older server whose minimal TLS version was never set: no single documented meaning, UNKNOWN.
    row("rg-legacy", SQLT, "cspm-lab-sql-legacy", {"owner": "platform"}, publicNetworkAccess="Disabled", minimalTlsVersion=None),
]
sites = [
    row("rg-web", WEBT, "cspm-lab-app", {"owner": "web-team", "cspm:visibility": "public"}, httpsOnly=None),
    row("rg-web", WEBT, "cspm-lab-app-secure", {"owner": "web-team", "cspm:visibility": "public"}, httpsOnly=True),
]

doc = {
    "schema_version": "1", "kind": "azure-resource-graph",
    "label": "DEMO subscription (fictitious, recorded Resource Graph rows)",
    "subscription_id": SUB, "recorded_at": AT,
    "results": {
        "storage": {"status": "COMPLETE", "pages": 1, "rows": storage},
        "nsg": {"status": "COMPLETE", "pages": 1, "rows": nsgs},
        "nic": {"status": "COMPLETE", "pages": 1, "rows": nics},
        "vm": {"status": "COMPLETE", "pages": 1, "rows": vms},
        "keyvault": {"status": "COMPLETE", "pages": 1, "rows": vaults},
        "sql": {"status": "COMPLETE", "pages": 1, "rows": sqls},
        "web": {"status": "COMPLETE", "pages": 1, "rows": sites},
    },
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(doc, fh, indent=1, sort_keys=True)
    fh.write("\n")
print("wrote", os.path.relpath(OUT))
