"""Frozen evaluation set eval-set-azure-v2: eval-set-azure-v1 plus cases for the five Azure
rules of the coverage extension C1 (ADR-0011): AZ-KV-01, AZ-KV-02, AZ-SQL-01, AZ-SQL-02 and
AZ-APP-01, labelled by the oracle below before the scanner ran. eval-set-azure-v1 stays frozen.
Only the Azure set is written here (the Kubernetes sets have their own generators).

Description of the v1 generator follows.

Frozen evaluation sets for the extensions (E1 Kubernetes, E2 Azure), built
like eval-set-v1: labelled canonical records and an oracle that is independent
of the scanner (this file never imports or runs the Rego rules; it re-implements
the rule text of policies/kubernetes and policies/azure in Python).

Labels are computed and committed BEFORE the scanner is run; the .sha256 files
freeze them. A label change requires a new version and a journal entry in
benchmarks/README.md.

Run: python lab/generate/make_ext_eval_sets.py   (deterministic, seed 20261214)
"""
import hashlib, ipaddress, json, os, random
from collections import Counter

SEED = 20261214
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "..", "expected")
DROP = object()

# Baseline values used by the oracle (policies/catalog/baseline.default.json).
APPROVED_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
ADMIN_SUBJECTS = {"Group:system:masters", "Group:kubeadm:cluster-admins"}  # kubeadm >= 1.29 binds its admin group to cluster-admin

# Fields per type (a field absent from the record is UNKNOWN: absent never means false).
FIELDS = {
    "k8s.workload": ["containers", "pod_security", "host_network", "host_pid", "host_ipc"],
    "k8s.service": ["service_type", "load_balancer_source_ranges", "external_ips"],
    "k8s.role": ["rules", "builtin"],
    "k8s.role_binding": ["role_ref", "subjects", "builtin"],
    "k8s.namespace": ["network_policies"],
    "azure.storage.account": ["allow_blob_public_access", "https_only", "minimum_tls_version", "public_network_access",
                              "network_default_action", "allow_shared_key_access"],
    "azure.network.nsg": ["security_rules"],
    "azure.compute.vm": ["os_type", "password_authentication_disabled", "encryption_at_host", "network.public_ip"],
    "azure.keyvault.vault": ["purge_protection", "public_network_access", "network_default_action"],
    "azure.sql.server": ["public_network_access", "minimal_tls_version"],
    "azure.web.site": ["https_only"],
}

def get(d, path):
    for p in path.split("."):
        if not isinstance(d, dict) or p not in d:
            return None
        d = d[p]
    return d

def states_of(typ, data, errors, unknown):
    st = {}
    for f in FIELDS[typ]:
        if f in errors: st[f] = "ERROR"
        elif f in unknown or get(data, f) is None: st[f] = "UNKNOWN"
        else: st[f] = "KNOWN"
    return st

def need(st, fields):
    return [f for f in fields if st.get(f) != "KNOWN"]

# ---- oracle: Kubernetes --------------------------------------------------------

def eff(c, pod, k):
    v = c.get(k)
    return v if v is not None else pod.get(k)

def k8s_oracle(pid, data, st, ctx):
    sysns = ctx["system_namespace"]
    cs = data.get("containers") or []
    pod = data.get("pod_security") or {}
    if pid in ("K8S-01", "K8S-02", "K8S-03", "K8S-04", "K8S-05", "K8S-06"):
        if sysns: return "NOT_APPLICABLE"
        f = {"K8S-03": ["containers", "pod_security"], "K8S-05": ["host_network", "host_pid", "host_ipc"]}.get(pid, ["containers"])
        if need(st, f): return "UNKNOWN"
        if pid == "K8S-01": bad = any(c.get("privileged") is True for c in cs)
        if pid == "K8S-02": bad = any(c.get("privileged") is True or c.get("allow_privilege_escalation") in (None, True) for c in cs)
        if pid == "K8S-03":
            def enforced(c):
                u = eff(c, pod, "run_as_user")
                return eff(c, pod, "run_as_non_root") is True or (isinstance(u, int) and u > 0)
            bad = any(not enforced(c) for c in cs)
        if pid == "K8S-04": bad = any(not (c.get("limits_cpu") is True and c.get("limits_memory") is True) for c in cs if not c.get("init"))
        if pid == "K8S-05": bad = any(data[h] is True for h in ("host_network", "host_pid", "host_ipc"))
        if pid == "K8S-06":
            danger = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF", "PERFMON", "SYS_BOOT"}
            bad = any(cap in danger for c in cs for cap in c.get("capabilities_add", []))
        return "FAIL" if bad else "PASS"
    if pid == "K8S-07":
        if ctx["declared_public"] or sysns: return "NOT_APPLICABLE"
        if need(st, FIELDS["k8s.service"]): return "UNKNOWN"
        t, ranges = data["service_type"], data["load_balancer_source_ranges"]
        def approved(r):
            return any(ipaddress.ip_network(r, strict=False).subnet_of(ipaddress.ip_network(a)) for a in APPROVED_CIDRS
                       if ipaddress.ip_network(r, strict=False).version == ipaddress.ip_network(a).version)
        exposed = t == "NodePort" or bool(data["external_ips"]) or (t == "LoadBalancer" and (not ranges or not all(approved(r) for r in ranges)))
        return "FAIL" if exposed else "PASS"
    if pid == "K8S-08":
        if sysns or (st["builtin"] == "KNOWN" and data["builtin"] is True): return "NOT_APPLICABLE"
        if need(st, ["rules", "builtin"]): return "UNKNOWN"
        bad = any("*" in r.get("verbs", []) + r.get("resources", []) for r in data["rules"])
        return "FAIL" if bad else "PASS"
    if pid == "K8S-09":
        ref = data.get("role_ref")
        if st["role_ref"] == "KNOWN" and not (ref["kind"] == "ClusterRole" and ref["name"] == "cluster-admin"): return "NOT_APPLICABLE"
        if st["builtin"] == "KNOWN" and data["builtin"] is True: return "NOT_APPLICABLE"
        if need(st, FIELDS["k8s.role_binding"]): return "UNKNOWN"
        def sid(s):
            return f"ServiceAccount:{s.get('namespace', '')}/{s['name']}" if s["kind"] == "ServiceAccount" else f"{s['kind']}:{s['name']}"
        return "FAIL" if any(sid(s) not in ADMIN_SUBJECTS for s in data["subjects"]) else "PASS"
    if pid == "K8S-10":
        if sysns: return "NOT_APPLICABLE"
        if need(st, ["network_policies"]): return "UNKNOWN"
        deny = any(p["selects_all_pods"] and "Ingress" in p["policy_types"] and p["ingress_rules"] == 0 for p in data["network_policies"])
        return "PASS" if deny else "FAIL"
    raise ValueError(pid)

# ---- oracle: Azure ------------------------------------------------------------------

INTERNET = {"*", "internet", "any", "0.0.0.0/0", "::/0"}

def covers(spec, port):
    if spec == "*": return True
    if spec.isdigit(): return int(spec) == port
    parts = spec.split("-")
    return len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit() and int(parts[0]) <= port <= int(parts[1])

def open_rules(rules):
    return [r for r in rules if r["direction"].lower() == "inbound" and r["access"].lower() == "allow"
            and any(s.lower() in INTERNET for s in r["source_prefixes"])]

def az_oracle(pid, data, st, ctx):
    if pid == "AZ-STG-01":
        if ctx["declared_public"]: return "NOT_APPLICABLE"
        if need(st, ["allow_blob_public_access"]): return "UNKNOWN"
        return "FAIL" if data["allow_blob_public_access"] else "PASS"
    if pid == "AZ-STG-02":
        if need(st, ["https_only"]): return "UNKNOWN"
        return "PASS" if data["https_only"] else "FAIL"
    if pid == "AZ-STG-03":
        if need(st, ["minimum_tls_version"]): return "UNKNOWN"
        return "FAIL" if data["minimum_tls_version"] in ("TLS1_0", "TLS1_1") else "PASS"
    if pid == "AZ-STG-04":
        if not ctx["declared_private"]: return "NOT_APPLICABLE"
        f = ["public_network_access", "network_default_action"]
        if need(st, f): return "UNKNOWN"
        return "FAIL" if data[f[0]] == "Enabled" and data[f[1]] == "Allow" else "PASS"
    if pid == "AZ-STG-05":
        if need(st, ["allow_shared_key_access"]): return "UNKNOWN"
        return "FAIL" if data["allow_shared_key_access"] else "PASS"
    if pid in ("AZ-NSG-01", "AZ-NSG-02"):
        if need(st, ["security_rules"]): return "UNKNOWN"
        rules = open_rules(data["security_rules"])
        if pid == "AZ-NSG-01":
            bad = any(r["protocol"].lower() in ("*", "tcp") and any(covers(p, port) for p in r["destination_ports"] for port in (22, 3389)) for r in rules)
        else:
            bad = any(p in ("*", "0-65535") for r in rules for p in r["destination_ports"])
        return "FAIL" if bad else "PASS"
    if pid == "AZ-VM-01":
        if not ctx["declared_private"]: return "NOT_APPLICABLE"
        if need(st, ["network.public_ip"]): return "UNKNOWN"
        return "FAIL" if get(data, "network.public_ip") else "PASS"
    if pid == "AZ-VM-02":
        if st["os_type"] == "KNOWN" and data["os_type"] == "Windows": return "NOT_APPLICABLE"
        if need(st, ["os_type", "password_authentication_disabled"]): return "UNKNOWN"
        return "PASS" if data["password_authentication_disabled"] else "FAIL"
    if pid == "AZ-VM-03":
        if need(st, ["encryption_at_host"]): return "UNKNOWN"
        return "PASS" if data["encryption_at_host"] else "FAIL"
    # ---- C1 (ADR-0011), from the rule text
    if pid == "AZ-KV-01":
        if need(st, ["purge_protection"]): return "UNKNOWN"
        return "PASS" if data["purge_protection"] else "FAIL"
    if pid == "AZ-KV-02":
        if ctx["declared_public"]: return "NOT_APPLICABLE"
        if need(st, ["public_network_access", "network_default_action"]): return "UNKNOWN"
        return "FAIL" if data["public_network_access"] == "Enabled" and data["network_default_action"] == "Allow" else "PASS"
    if pid == "AZ-SQL-01":
        if ctx["declared_public"]: return "NOT_APPLICABLE"
        if need(st, ["public_network_access"]): return "UNKNOWN"
        return "PASS" if data["public_network_access"] == "Disabled" else "FAIL"
    if pid == "AZ-SQL-02":
        if need(st, ["minimal_tls_version"]): return "UNKNOWN"
        return "PASS" if data["minimal_tls_version"] in ("1.2", "1.3") else "FAIL"
    if pid == "AZ-APP-01":
        if need(st, ["https_only"]): return "UNKNOWN"
        return "PASS" if data["https_only"] else "FAIL"
    raise ValueError(pid)

# ---- case builders --------------------------------------------------------------------

def build(name, prefix, provider, scope, cases_spec):
    cases = []
    for pid, typ, data, label, region, errors, unknown, evidence in cases_spec:
        cid = f"{prefix}-{len(cases)+1:03d}"
        st = states_of(typ, data, set(errors), set(unknown))
        tags = data.get("tags") or {}
        ns = data.get("name") if typ == "k8s.namespace" else region
        ctx = {"declared_public": tags.get("cspm:visibility") == "public", "declared_private": tags.get("cspm:visibility") == "private",
               "system_namespace": ns in SYSTEM_NS}
        status = (k8s_oracle if provider == "kubernetes" else az_oracle)(pid, data, st, ctx)
        rec = {"provider": provider, "scope_id": scope, "region": region, "type": typ,
               "native_id": f"{cid}-{typ.split('.')[-1]}", "name": label, "data": data, "unknown": sorted(unknown),
               "field_errors": {e: "Forbidden" for e in errors}, "collector": "eval", "operation": "eval",
               "observed_at": "2026-12-14T00:00:00Z"}
        cases.append({"case_id": cid, "source": provider, "type": typ, "policy_id": pid, "policy_version": 1,
                      "expected_status": status, "reason": label, "evidence_paths": evidence or [f for f in FIELDS[typ] if f in data],
                      "coverage_rule": False, "context_overrides": {}, "record": rec})
    random.Random(SEED).shuffle(cases)
    doc = {"version": name, "frozen": True, "seed": SEED, "baseline": "policies/catalog/baseline.default.json",
           "oracle": "lab/generate/make_azure_eval_set_v2.py (independent Python re-implementation of the rule text)",
           "excluded_from_metrics": [], "cases": cases}
    data = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = os.path.join(OUT, name + ".json")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(data)
    with open(path.replace(".json", ".sha256"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(hashlib.sha256(data.encode()).hexdigest() + f"  {name}.json\n")
    print(name, len(cases), "cases", dict(Counter(c["expected_status"] for c in cases)))

def ctr(name="app", **kw):
    c = {"name": name, "image": "registry.local/app:1.0", "init": False, "privileged": None, "allow_privilege_escalation": None,
         "run_as_non_root": None, "run_as_user": None, "read_only_root_filesystem": None, "capabilities_add": [],
         "capabilities_drop": [], "limits_cpu": True, "limits_memory": True}
    c.update(kw)
    return c

SAFE = dict(allow_privilege_escalation=False, run_as_non_root=True, run_as_user=10001, capabilities_drop=["ALL"])

def wl(containers, pod=None, host=(False, False, False), drop=()):
    d = {"kind": "Deployment", "containers": containers, "pod_security": pod or {"run_as_non_root": None, "run_as_user": None},
         "host_network": host[0], "host_pid": host[1], "host_ipc": host[2], "tags": {"owner": "team"}}
    for k in drop:
        d.pop(k, None)
    return d

K = []
def k(pid, typ, data, label, region="shop", errors=(), unknown=(), evidence=None):
    K.append((pid, typ, data, label, region, errors, unknown, evidence))

W = "k8s.workload"
k("K8S-01", W, wl([ctr(**SAFE)]), "hardened container")
k("K8S-01", W, wl([ctr(**SAFE), ctr("sidecar", privileged=True)]), "privileged sidecar")
k("K8S-01", W, wl([ctr("init", init=True, privileged=True), ctr(**SAFE)]), "privileged init container")
k("K8S-01", W, wl([ctr(privileged=True)]), "privileged agent in kube-system", region="kube-system")
k("K8S-01", W, wl([], drop=["containers"]), "pod template unreadable", unknown=["containers"])
k("K8S-02", W, wl([ctr()]), "escalation unset (API default: allowed)")
k("K8S-02", W, wl([ctr(**SAFE)]), "escalation disabled")
k("K8S-02", W, wl([ctr(allow_privilege_escalation=False, privileged=True)]), "privileged overrides disabled escalation")
k("K8S-03", W, wl([ctr()]), "user left to the image")
k("K8S-03", W, wl([ctr()], pod={"run_as_non_root": True, "run_as_user": None}), "pod enforces non-root")
k("K8S-03", W, wl([ctr(run_as_user=0)], pod={"run_as_non_root": None, "run_as_user": 1000}), "container user 0 overrides pod user")
k("K8S-03", W, wl([ctr(run_as_user=1000)]), "explicit non-zero user")
k("K8S-04", W, wl([ctr(**SAFE)]), "limits set")
k("K8S-04", W, wl([ctr(limits_memory=False)]), "memory limit missing")
k("K8S-04", W, wl([ctr("init", init=True, limits_cpu=False, limits_memory=False), ctr(**SAFE)]), "init container without limits")
k("K8S-05", W, wl([ctr(**SAFE)]), "isolated pod")
k("K8S-05", W, wl([ctr(**SAFE)], host=(True, False, False)), "host network")
k("K8S-05", W, wl([ctr(**SAFE)], drop=["host_ipc"]), "host IPC unknown", unknown=["host_ipc"])
k("K8S-06", W, wl([ctr(capabilities_add=["NET_BIND_SERVICE"])]), "narrow capability")
k("K8S-06", W, wl([ctr(capabilities_add=["SYS_PTRACE"])]), "ptrace capability")
k("K8S-06", W, wl([ctr(capabilities_add=["ALL"])]), "all capabilities")
S = "k8s.service"
def svc(t, ranges=(), ips=(), tags=None):
    return {"service_type": t, "load_balancer_source_ranges": list(ranges), "external_ips": list(ips), "selector": {"app": "x"}, "ports": [], "tags": tags or {}}
k("K8S-07", S, svc("ClusterIP"), "internal service")
k("K8S-07", S, svc("NodePort"), "node port")
k("K8S-07", S, svc("LoadBalancer"), "load balancer open to all")
k("K8S-07", S, svc("LoadBalancer", ranges=["10.20.0.0/16"]), "load balancer, approved range")
k("K8S-07", S, svc("LoadBalancer", ranges=["10.20.0.0/16", "198.51.100.0/24"]), "load balancer, one unapproved range")
k("K8S-07", S, svc("NodePort", tags={"cspm:visibility": "public"}), "declared public node port")
k("K8S-07", S, svc("ClusterIP", ips=["203.0.113.7"]), "external IP on ClusterIP")
R = "k8s.role"
k("K8S-08", R, {"kind": "ClusterRole", "rules": [{"api_groups": [""], "resources": ["pods"], "verbs": ["get", "list"]}], "builtin": False}, "read pods", region="global")
k("K8S-08", R, {"kind": "ClusterRole", "rules": [{"api_groups": ["apps"], "resources": ["*"], "verbs": ["get"]}], "builtin": False}, "wildcard resources", region="global")
k("K8S-08", R, {"kind": "ClusterRole", "rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}], "builtin": True}, "built-in cluster-admin", region="global")
k("K8S-08", R, {"kind": "ClusterRole", "aggregated": True, "builtin": False}, "aggregated role in a manifest", region="global", unknown=["rules"])
k("K8S-08", R, {"kind": "Role", "rules": [{"api_groups": [""], "resources": ["secrets"], "verbs": ["*"]}], "builtin": False}, "wildcard verbs on secrets")
B = "k8s.role_binding"
def crb(ref, subjects, builtin=False):
    return {"kind": "ClusterRoleBinding", "role_ref": {"kind": "ClusterRole", "name": ref}, "subjects": subjects, "builtin": builtin}
k("K8S-09", B, crb("cluster-admin", [{"kind": "Group", "name": "system:masters", "namespace": ""}]), "masters group", region="global")
k("K8S-09", B, crb("cluster-admin", [{"kind": "ServiceAccount", "name": "ci", "namespace": "build"}]), "CI service account", region="global")
k("K8S-09", B, crb("cluster-admin", [{"kind": "User", "name": "alice", "namespace": ""}], builtin=True), "built-in binding", region="global")
k("K8S-09", B, crb("view", [{"kind": "User", "name": "alice", "namespace": ""}]), "view role", region="global")
k("K8S-09", B, {"kind": "ClusterRoleBinding", "role_ref": {"kind": "ClusterRole", "name": "cluster-admin"}, "builtin": False}, "subjects unreadable", region="global", errors=["subjects"])
N = "k8s.namespace"
deny = {"name": "deny", "selects_all_pods": True, "policy_types": ["Ingress"], "ingress_rules": 0, "egress_rules": 0}
k("K8S-10", N, {"name": "shop", "network_policies": [deny]}, "default deny present", region="global")
k("K8S-10", N, {"name": "shop", "network_policies": []}, "no network policy", region="global")
k("K8S-10", N, {"name": "shop", "network_policies": [{**deny, "policy_types": ["Egress"]}]}, "egress-only deny", region="global")
k("K8S-10", N, {"name": "shop", "network_policies": [{**deny, "ingress_rules": 1}]}, "select-all policy that allows ingress", region="global")
k("K8S-10", N, {"name": "shop"}, "policy list denied", region="global", unknown=["network_policies"])
k("K8S-10", N, {"name": "kube-system", "network_policies": []}, "system namespace", region="global")

A = []
def a(pid, typ, data, label, errors=(), unknown=(), evidence=None):
    A.append((pid, typ, data, label, "westeurope", errors, unknown, evidence))
ST = "azure.storage.account"
def stg(**kw):
    d = {"name": "s", "resource_group": "rg", "allow_blob_public_access": False, "https_only": True, "minimum_tls_version": "TLS1_2",
         "public_network_access": "Disabled", "network_default_action": "Deny", "allow_shared_key_access": False,
         "tags": {"owner": "data", "cspm:visibility": "private"}}
    for kk, v in kw.items():
        if v is DROP: d.pop(kk, None)
        else: d[kk] = v
    return d
a("AZ-STG-01", ST, stg(), "public blobs disabled")
a("AZ-STG-01", ST, stg(allow_blob_public_access=True), "public blobs allowed on private account")
a("AZ-STG-01", ST, stg(allow_blob_public_access=True, tags={"cspm:visibility": "public"}), "declared public website")
a("AZ-STG-01", ST, stg(allow_blob_public_access=DROP), "property never set on old account", unknown=["allow_blob_public_access"])
a("AZ-STG-02", ST, stg(), "https only")
a("AZ-STG-02", ST, stg(https_only=False), "http allowed")
a("AZ-STG-03", ST, stg(), "TLS 1.2")
a("AZ-STG-03", ST, stg(minimum_tls_version="TLS1_1"), "TLS 1.1")
a("AZ-STG-03", ST, stg(minimum_tls_version="TLS1_0"), "unset version recorded as documented default TLS 1.0")
a("AZ-STG-04", ST, stg(public_network_access="Enabled", network_default_action="Allow"), "private account open to all networks")
a("AZ-STG-04", ST, stg(public_network_access="Enabled", network_default_action="Deny"), "public endpoint behind network rules")
a("AZ-STG-04", ST, stg(public_network_access="Enabled", network_default_action="Allow", tags={"owner": "web"}), "undeclared account")
a("AZ-STG-04", ST, stg(network_default_action=DROP), "network rules unreadable", errors=["network_default_action"])
a("AZ-STG-05", ST, stg(), "shared key disabled")
a("AZ-STG-05", ST, stg(allow_shared_key_access=True), "shared key allowed")
NS = "azure.network.nsg"
def r(src, ports, proto="Tcp", access="Allow", direction="Inbound"):
    return {"name": "r", "direction": direction, "access": access, "protocol": proto, "priority": 100, "source_prefixes": [src], "destination_ports": ports}
a("AZ-NSG-01", NS, {"security_rules": [r("10.0.0.0/8", ["22"])]}, "ssh from the vnet only")
a("AZ-NSG-01", NS, {"security_rules": [r("Internet", ["22"])]}, "ssh from Internet")
a("AZ-NSG-01", NS, {"security_rules": [r("*", ["3000-4000"])]}, "port range covering RDP")
a("AZ-NSG-01", NS, {"security_rules": [r("Internet", ["22"], proto="Udp")]}, "udp only")
a("AZ-NSG-01", NS, {"security_rules": [r("Internet", ["22"], access="Deny")]}, "deny rule")
a("AZ-NSG-01", NS, {}, "rules unreadable", errors=["security_rules"])
a("AZ-NSG-02", NS, {"security_rules": [r("Internet", ["443"])]}, "https only from Internet")
a("AZ-NSG-02", NS, {"security_rules": [r("0.0.0.0/0", ["*"], proto="*")]}, "everything from Internet")
a("AZ-NSG-02", NS, {"security_rules": [r("Any", ["0-65535"])]}, "full port range from Any")
VM = "azure.compute.vm"
def vm(**kw):
    d = {"name": "vm", "os_type": "Linux", "password_authentication_disabled": True, "encryption_at_host": True,
         "network": {"public_ip": False}, "tags": {"owner": "app", "cspm:visibility": "private"}}
    for kk, v in kw.items():
        if v is DROP: d.pop(kk, None)
        else: d[kk] = v
    return d
a("AZ-VM-01", VM, vm(), "private VM without public IP")
a("AZ-VM-01", VM, vm(network={"public_ip": True}), "private VM with public IP")
a("AZ-VM-01", VM, vm(network=DROP), "NIC outside the collected scope", unknown=["network.public_ip"])
a("AZ-VM-01", VM, vm(network={"public_ip": True}, tags={"cspm:visibility": "public"}), "declared public web VM")
a("AZ-VM-02", VM, vm(), "ssh keys only")
a("AZ-VM-02", VM, vm(password_authentication_disabled=False), "password authentication on")
a("AZ-VM-02", VM, vm(os_type="Windows", password_authentication_disabled=DROP), "Windows VM")
a("AZ-VM-03", VM, vm(), "encryption at host on")
a("AZ-VM-03", VM, vm(encryption_at_host=False), "encryption at host off (documented default)")

# ---- v2 additions: C1 rules (ADR-0011) ------------------------------------------------
KV = "azure.keyvault.vault"
def kv(**kw):
    d = {"name": "kv", "purge_protection": True, "public_network_access": "Disabled", "network_default_action": "Deny", "tags": {"owner": "data"}}
    for k_, v in kw.items():
        if v is DROP: d.pop(k_, None)
        else: d[k_] = v
    return d
a("AZ-KV-01", KV, kv(), "purge protection on")
a("AZ-KV-01", KV, kv(purge_protection=False), "purge protection never enabled (documented default)")
a("AZ-KV-01", KV, kv(purge_protection=DROP), "vault properties denied", errors=["purge_protection"])
a("AZ-KV-02", KV, kv(), "private vault")
a("AZ-KV-02", KV, kv(public_network_access="Enabled", network_default_action="Deny"), "public endpoint, firewall denies")
a("AZ-KV-02", KV, kv(public_network_access="Enabled", network_default_action="Allow"), "open to all networks")
a("AZ-KV-02", KV, kv(public_network_access="Enabled", network_default_action="Allow", tags={"cspm:visibility": "public"}), "declared public")
a("AZ-KV-02", KV, kv(network_default_action=DROP), "network rules unknown", unknown=["network_default_action"])
SQ = "azure.sql.server"
def sql(**kw):
    d = {"name": "sql", "public_network_access": "Disabled", "minimal_tls_version": "1.2", "tags": {"owner": "data"}}
    for k_, v in kw.items():
        if v is DROP: d.pop(k_, None)
        else: d[k_] = v
    return d
a("AZ-SQL-01", SQ, sql(), "public endpoint off")
a("AZ-SQL-01", SQ, sql(public_network_access="Enabled"), "public endpoint on")
a("AZ-SQL-01", SQ, sql(public_network_access="SecuredByPerimeter"), "secured by perimeter (not disabled)")
a("AZ-SQL-01", SQ, sql(public_network_access="Enabled", tags={"cspm:visibility": "public"}), "declared public")
a("AZ-SQL-02", SQ, sql(), "TLS 1.2")
a("AZ-SQL-02", SQ, sql(minimal_tls_version="1.3"), "TLS 1.3")
a("AZ-SQL-02", SQ, sql(minimal_tls_version="1.0"), "TLS 1.0")
a("AZ-SQL-02", SQ, sql(minimal_tls_version="None"), "no minimum")
a("AZ-SQL-02", SQ, sql(minimal_tls_version=DROP), "never set: no single documented meaning", unknown=["minimal_tls_version"])
WA = "azure.web.site"
a("AZ-APP-01", WA, {"name": "app", "https_only": True, "tags": {}}, "HTTPS only")
a("AZ-APP-01", WA, {"name": "app", "https_only": False, "tags": {}}, "HTTP allowed (documented default)")
a("AZ-APP-01", WA, {"name": "app", "tags": {}}, "site properties denied", errors=["https_only"])

build("eval-set-azure-v2", "az2", "azure", "00000000-0000-4000-8000-00000000eva1", A)
