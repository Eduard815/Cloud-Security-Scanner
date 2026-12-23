"""Frozen evaluation set eval-set-k8s-v3: eval-set-k8s-v2 plus cases for the six Kubernetes
rules of the coverage extension C1 (ADR-0011): K8S-11 to K8S-16, labelled by the oracle below
before the scanner ran. eval-set-k8s-v2 stays frozen.

Description of the v2 generator follows.

Frozen evaluation set eval-set-k8s-v2: the Kubernetes rules after the review against
Kubescape's own test cases (benchmarks/results/kubescape-testcases.md), which moved
K8S-02, K8S-04, K8S-06 and K8S-08 to version 2. eval-set-k8s-v1 stays frozen; its cases
for those rules are reported as stale. Derived from make_ext_eval_sets.py; only the
oracle text of the four rules and the new cases differ.

Original description of the v1 generator follows.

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

SEED = 20261215
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "..", "expected")
DROP = object()
VERSIONS = {"K8S-02": 2, "K8S-04": 2, "K8S-06": 2, "K8S-08": 2}

# Baseline values used by the oracle (policies/catalog/baseline.default.json).
APPROVED_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
SYSTEM_NS = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
ADMIN_SUBJECTS = {"Group:system:masters", "Group:kubeadm:cluster-admins"}  # kubeadm >= 1.29 binds its admin group to cluster-admin

# Fields per type (a field absent from the record is UNKNOWN: absent never means false).
FIELDS = {
    "k8s.workload": ["containers", "pod_security", "host_network", "host_pid", "host_ipc", "os", "host_path_volumes"],
    "k8s.ingress": ["hosts", "tls_sections", "tls_hosts"],
    "k8s.service": ["service_type", "load_balancer_source_ranges", "external_ips"],
    "k8s.role": ["rules", "builtin"],
    "k8s.role_binding": ["role_ref", "subjects", "builtin"],
    "k8s.namespace": ["network_policies"],
    "azure.storage.account": ["allow_blob_public_access", "https_only", "minimum_tls_version", "public_network_access",
                              "network_default_action", "allow_shared_key_access"],
    "azure.network.nsg": ["security_rules"],
    "azure.compute.vm": ["os_type", "password_authentication_disabled", "encryption_at_host", "network.public_ip"],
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
        # v2: Linux-only settings do not apply to pods declared for Windows.
        if pid in ("K8S-02", "K8S-06") and st.get("os") == "KNOWN" and data.get("os") == "windows": return "NOT_APPLICABLE"
        f = {"K8S-03": ["containers", "pod_security"], "K8S-05": ["host_network", "host_pid", "host_ipc"]}.get(pid, ["containers"])
        if need(st, f): return "UNKNOWN"
        if pid == "K8S-01": bad = any(c.get("privileged") is True for c in cs)
        if pid == "K8S-02": bad = any(c.get("privileged") is True or c.get("allow_privilege_escalation") in (None, True) for c in cs)
        if pid == "K8S-03":
            def enforced(c):
                u = eff(c, pod, "run_as_user")
                return eff(c, pod, "run_as_non_root") is True or (isinstance(u, int) and u > 0)
            bad = any(not enforced(c) for c in cs)
        # v2: init containers need limits too; ephemeral containers cannot set resources.
        if pid == "K8S-04": bad = any(not (c.get("limits_cpu") is True and c.get("limits_memory") is True) for c in cs if not c.get("ephemeral"))
        if pid == "K8S-05": bad = any(data[h] is True for h in ("host_network", "host_pid", "host_ipc"))
        if pid == "K8S-06":
            danger = {"ALL", "SYS_ADMIN", "NET_ADMIN", "NET_RAW", "SYS_PTRACE", "SYS_MODULE", "DAC_READ_SEARCH", "SYS_RAWIO", "BPF",
                      "PERFMON", "SYS_BOOT", "SETPCAP", "MAC_OVERRIDE", "MAC_ADMIN"}  # v2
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
        if st["builtin"] == "KNOWN" and data["builtin"] is True: return "NOT_APPLICABLE"  # v2: system namespaces evaluated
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
    # ---- C1 (ADR-0011), from the rule text
    if pid in ("K8S-11", "K8S-12", "K8S-13", "K8S-14", "K8S-15", "K8S-16") and ctx["system_namespace"]:
        return "NOT_APPLICABLE"
    if pid in ("K8S-13", "K8S-14") and data.get("os") == "windows":
        return "NOT_APPLICABLE"
    if pid == "K8S-11":
        if need(st, ["host_path_volumes"]): return "UNKNOWN"
        return "FAIL" if data["host_path_volumes"] else "PASS"
    if pid == "K8S-16":
        if need(st, ["hosts", "tls_sections", "tls_hosts"]): return "UNKNOWN"
        if data["tls_sections"] == 0: return "FAIL"
        return "FAIL" if any(h and h not in data["tls_hosts"] for h in data["hosts"]) else "PASS"
    cs = data.get("containers") or []
    if pid == "K8S-12":
        if need(st, ["containers"]): return "UNKNOWN"
        if any("host_ports" not in c for c in cs): return "UNKNOWN"
        return "FAIL" if any(c["host_ports"] for c in cs) else "PASS"
    if pid == "K8S-13":
        if need(st, ["containers", "pod_security"]): return "UNKNOWN"
        if any("seccomp_profile" not in c for c in cs): return "UNKNOWN"
        pod = data["pod_security"]
        return "FAIL" if any(eff(c, pod, "seccomp_profile") not in ("RuntimeDefault", "Localhost") for c in cs) else "PASS"
    if pid == "K8S-14":
        if need(st, ["containers"]): return "UNKNOWN"
        return "FAIL" if any(c.get("read_only_root_filesystem") is not True for c in cs) else "PASS"
    if pid == "K8S-15":
        if need(st, ["containers"]): return "UNKNOWN"
        def pinned(img):
            if "@sha256:" in img: return True
            if "@" in img: return False
            last = img.split("/")[-1]
            return ":" in last and last.split(":")[-1] not in ("", "latest")
        return "FAIL" if any(not pinned(c["image"]) for c in cs) else "PASS"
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
        cases.append({"case_id": cid, "source": provider, "type": typ, "policy_id": pid, "policy_version": VERSIONS.get(pid, 1),
                      "expected_status": status, "reason": label, "evidence_paths": evidence or [f for f in FIELDS[typ] if f in data],
                      "coverage_rule": False, "context_overrides": {}, "record": rec})
    random.Random(SEED).shuffle(cases)
    doc = {"version": name, "frozen": True, "seed": SEED, "baseline": "policies/catalog/baseline.default.json",
           "oracle": "lab/generate/make_k8s_eval_set_v3.py (independent Python re-implementation of the rule text)",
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


# ---- v2 additions (cases the review against Kubescape showed were missing) -------------
k("K8S-01", W, wl([ctr(**SAFE), ctr("debug", ephemeral=True, privileged=True)]), "privileged ephemeral container")
k("K8S-02", W, {**wl([ctr("iis")]), "os": "windows"}, "Windows pod (Linux-only setting)")
k("K8S-02", W, wl([ctr(**SAFE), ctr("debug", ephemeral=True)]), "ephemeral container with escalation unset")
k("K8S-03", W, wl([ctr(**SAFE), ctr("debug", ephemeral=True)]), "ephemeral container without non-root")
k("K8S-04", W, wl([ctr("init", init=True, limits_memory=False), ctr(**SAFE)]), "init container without memory limit")
k("K8S-04", W, wl([ctr(**SAFE), ctr("debug", ephemeral=True, limits_cpu=False, limits_memory=False)]), "ephemeral container without limits")
k("K8S-06", W, wl([ctr(capabilities_add=["NET_RAW"])]), "NET_RAW added")
k("K8S-06", W, wl([ctr(capabilities_add=["SETPCAP", "MAC_OVERRIDE"])]), "SETPCAP and MAC_OVERRIDE added")
k("K8S-06", W, {**wl([ctr(capabilities_add=["NET_ADMIN"])]), "os": "windows"}, "Windows pod with a capability")
k("K8S-08", R, {"kind": "Role", "rules": [{"api_groups": [""], "resources": ["*"], "verbs": ["*"]}], "builtin": False}, "custom wildcard role in kube-system", region="kube-system")

# ---- v3 additions: C1 rules (ADR-0011) -----------------------------------------------
def c3(name="app", **kw):
    return ctr(name, **{"host_ports": [], "seccomp_profile": None, **kw})
def wl3(containers, pod=None, paths=(), os_=None):
    d = wl(containers, pod or {"run_as_non_root": None, "run_as_user": None, "seccomp_profile": None})
    d["host_path_volumes"] = list(paths)
    if os_: d["os"] = os_
    return d
k("K8S-11", W, wl3([c3(**SAFE)]), "no hostPath")
k("K8S-11", W, wl3([c3(**SAFE)], paths=["/var/run/docker.sock"]), "docker socket mounted")
k("K8S-11", W, wl3([c3(**SAFE)], paths=["/"]), "node root mounted")
k("K8S-11", W, wl3([c3(**SAFE)], paths=["/var/log"]), "log collector in kube-system", region="kube-system")
k("K8S-11", W, wl([c3(**SAFE)]), "volumes not recorded", unknown=["host_path_volumes"])
k("K8S-12", W, wl3([c3(**SAFE)]), "no host port")
k("K8S-12", W, wl3([c3(**SAFE), c3("metrics", host_ports=[9100])]), "metrics on a host port")
k("K8S-12", W, wl3([ctr(**SAFE)]), "collected before host ports were recorded")
k("K8S-12", W, wl3([c3(host_ports=[53])]), "DNS in kube-system", region="kube-system")
k("K8S-13", W, wl3([c3(**SAFE)], pod={"run_as_non_root": True, "run_as_user": None, "seccomp_profile": "RuntimeDefault"}), "pod RuntimeDefault")
k("K8S-13", W, wl3([c3(**SAFE, seccomp_profile="Localhost")]), "container Localhost")
k("K8S-13", W, wl3([c3(**SAFE)]), "seccomp unset (Unconfined)")
k("K8S-13", W, wl3([c3(**SAFE, seccomp_profile="Unconfined")], pod={"run_as_non_root": True, "run_as_user": None, "seccomp_profile": "RuntimeDefault"}), "container overrides with Unconfined")
k("K8S-13", W, wl3([c3("iis")], os_="windows"), "Windows pod")
k("K8S-13", W, wl3([c3(**SAFE)]), "pod security unreadable", errors=["pod_security"])
k("K8S-14", W, wl3([c3(**SAFE, read_only_root_filesystem=True)]), "read-only root")
k("K8S-14", W, wl3([c3(**SAFE, read_only_root_filesystem=True), c3("sidecar")]), "sidecar writable (unset)")
k("K8S-14", W, wl3([c3(**SAFE, read_only_root_filesystem=False)]), "explicitly writable")
k("K8S-14", W, wl3([c3("iis")], os_="windows"), "Windows pod")
k("K8S-15", W, wl3([c3(**SAFE, image="registry.local:5000/shop/api:2.3.1")]), "version tag behind a registry port")
k("K8S-15", W, wl3([c3(**SAFE, image="nginx@sha256:" + "b" * 64)]), "digest")
k("K8S-15", W, wl3([c3(**SAFE, image="nginx")]), "no tag (latest)")
k("K8S-15", W, wl3([c3(**SAFE, image="registry.local:5000/shop/api")]), "registry port, no tag")
k("K8S-15", W, wl3([c3(**SAFE, image="redis:latest")]), "latest tag")
k("K8S-15", W, wl3([c3(**SAFE, image="nginx")]), "unpinned image in kube-system", region="kube-system")
I = "k8s.ingress"
def ing(hosts, tls_hosts, sections=None, tags=None):
    return {"hosts": hosts, "tls_sections": len(tls_hosts) and 1 if sections is None else sections, "tls_hosts": tls_hosts, "tags": tags or {"owner": "web"}}
k("K8S-16", I, ing(["shop.example"], ["shop.example"]), "TLS for its host")
k("K8S-16", I, ing(["shop.example", "admin.example"], ["shop.example"]), "admin host without TLS")
k("K8S-16", I, ing(["shop.example"], [], sections=0), "no TLS section")
k("K8S-16", I, ing([""], [], sections=1), "catch-all rule with a TLS section without hosts")
k("K8S-16", I, {"hosts": ["shop.example"], "tags": {}}, "TLS not recorded", unknown=["tls_sections", "tls_hosts"])

build("eval-set-k8s-v3", "k8s3", "kubernetes", "eval/cluster", K)
