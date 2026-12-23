"""cspm's Kubernetes rules against Kubescape's own test cases (independent labels).

Kubescape's regolibrary ships, for each rule, test cases written by its authors:
input manifests and the objects expected to fail (`expected.json`). Those labels
were not written by the author of the cspm rules, so they measure agreement with an
independent definition. Each pair below compares one cspm rule with the regolibrary
rule of the equivalent control, at the granularity Kubescape reports:

  workload rules   object = workload (Pod, Deployment, ...)
  K8S-04, K8S-05   split by the part of the evidence (CPU / memory; PID+IPC / network)
  K8S-07           object = workload; cspm: exposed through a Service that fails K8S-07
  K8S-08, K8S-09   object = the Role/ClusterRole (K8S-08) or binding (K8S-09) named in
                   Kubescape's alert for a subject
  K8S-10           object = declared Namespace

A disagreement is not automatically an error of either tool: rule definitions differ
(benchmarks/mapping.csv). Every disagreement is listed with the case, for review.

Run: python benchmarks/kubescape_testcases.py .tools/external/regolibrary .tools/bin/cspm(.exe)
"""
import glob, json, os, subprocess, sys, tempfile
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REGO, CSPM = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
OUT = os.path.join(ROOT, "benchmarks", "results", "kubescape-testcases")
WORKLOADS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}

PAIRS = [  # (comparison id, cspm policy, regolibrary rule dir, Kubescape control, object kind group, evidence part)
    ("K8S-01", "K8S-01", "rule-privileged-container", "C-0057", "workload", None),
    ("K8S-02", "K8S-02", "rule-allow-privilege-escalation", "C-0016", "workload", None),
    ("K8S-03", "K8S-03", "non-root-containers", "C-0013", "workload", None),
    ("K8S-04/cpu", "K8S-04", "resources-cpu-limits", "C-0270", "workload", "cpu"),
    ("K8S-04/memory", "K8S-04", "resources-memory-limits", "C-0271", "workload", "memory"),
    ("K8S-05/pid-ipc", "K8S-05", "host-pid-ipc-privileges", "C-0038", "workload", "pid-ipc"),
    ("K8S-05/network", "K8S-05", "host-network-access", "C-0041", "workload", "network"),
    ("K8S-06", "K8S-06", "insecure-capabilities", "C-0046", "workload", None),
    ("K8S-07", "K8S-07", "exposure-to-internet", "C-0256", "exposed-workload", None),
    ("K8S-08", "K8S-08", "rule-list-all-cluster-admins-v1", "C-0187", "role", None),
    ("K8S-09", "K8S-09", "cluster-admin-role", "C-0185", "binding", None),
    ("K8S-10", "K8S-10", "internal-networking", "C-0206", "namespace", None),
    # coverage extension C1 (ADR-0011)
    ("K8S-11", "K8S-11", "alert-any-hostpath", "C-0048", "workload", None),
    ("K8S-12", "K8S-12", "container-hostPort", "C-0044", "workload", None),
    ("K8S-13", "K8S-13", "set-seccomp-profile-RuntimeDefault", "C-0210", "workload", None),
    ("K8S-14", "K8S-14", "immutable-container-filesystem", "C-0017", "workload", None),
    ("K8S-16", "K8S-16", "ingress-no-tls", "C-0263", "ingress", None),
]


def load_expected(case):
    p = os.path.join(case, "expected.json")
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, list) else ([data] if data else [])


def flagged(expected, group):
    """Objects Kubescape expects to fail, as (kind, name), at the comparison granularity."""
    out = set()
    for a in expected:
        ao = a.get("alertObject") or {}
        objs = list(ao.get("k8sApiObjects") or [])
        ext = ao.get("externalObjects") or {}
        related = list(ext.get("relatedObjects") or []) + [r.get("object", {}) for r in a.get("relatedObjects") or []]
        if group in ("role", "binding"):
            kinds = {"role": ("Role", "ClusterRole"), "binding": ("RoleBinding", "ClusterRoleBinding")}[group]
            for o in related + objs:
                if o.get("kind") in kinds:
                    out.add((o["kind"], o.get("metadata", {}).get("name")))
        else:
            for o in objs:
                out.add((o.get("kind"), o.get("metadata", {}).get("name")))
    return out


def scan(input_dir):
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "r.json")
        r = subprocess.run([CSPM, "scan", "--manifests", input_dir, "--workspace", "ks/case", "--at", "2026-12-15T00:00:00Z",
                            "--format", "json", "--out", out], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip()[:300])
        with open(out, encoding="utf-8") as f:
            res = json.load(f)
        for k in ("resources", "evaluations", "relations"):
            res[k] = res.get(k) or []  # Go writes null for an empty list
        return res


def verdicts(res, policy, group, part):
    """cspm verdict per object at the comparison granularity: FAIL or the status it got."""
    by_key = {r["resource_key"]: r for r in res["resources"]}
    obj = lambda k: tuple(by_key[k]["native_id"].split("/", 1)) if k in by_key else None
    out = {}
    evs = [e for e in res["evaluations"] if e["policy_id"] == policy]
    if group == "exposed-workload":
        failing_services = {e["resource_key"] for e in evs if e["status"] == "FAIL"}
        for r in res["resources"]:
            if r["type"] == "k8s.workload":
                out[obj(r["resource_key"])] = "PASS"
        for rel in res.get("relations") or []:
            if rel["kind"] == "EXPOSED_TO" and rel["from_key"] in failing_services and obj(rel["to_key"]):
                out[obj(rel["to_key"])] = "FAIL"
        return out
    for e in evs:
        o = obj(e["resource_key"])
        if o is None:
            continue
        status = e["status"]
        ev = e.get("evidence") or {}
        if part == "cpu" and status == "FAIL":
            status = "FAIL" if ev.get("without_cpu_limit") else "PASS"
        if part == "memory" and status == "FAIL":
            status = "FAIL" if ev.get("without_memory_limit") else "PASS"
        if part == "pid-ipc" and status == "FAIL":
            status = "FAIL" if set(ev.get("shared") or []) & {"host_pid", "host_ipc"} else "PASS"
        if part == "network" and status == "FAIL":
            status = "FAIL" if "host_network" in (ev.get("shared") or []) else "PASS"
        out[o] = status
    return out


def universe(res, group):
    kinds = {"workload": WORKLOADS, "exposed-workload": WORKLOADS, "role": {"Role", "ClusterRole"},
             "binding": {"RoleBinding", "ClusterRoleBinding"}, "namespace": {"Namespace"}, "ingress": {"Ingress"}}[group]
    out = set()
    for r in res["resources"]:
        kind, name = r["native_id"].split("/", 1)
        if kind in kinds:
            if kind == "Namespace" and r["field_states"].get("tags") != "KNOWN":
                continue  # only declared Namespace objects, as Kubescape reports them
            out.add((kind, name))
    return out


def explain(cid, case, obj, want, got, res, input_dir):
    """Reviewed reason of a disagreement, derived from the scan itself where possible."""
    kinds = set()
    for f in glob.glob(os.path.join(input_dir, "*")):
        with open(f, encoding="utf-8", errors="replace") as fh:
            kinds |= {l.split(":", 1)[1].strip() for l in fh if l.startswith("kind:")}
    if cid == "K8S-01" and want == "FAIL":
        k06 = verdicts(res, "K8S-06", "workload", None).get(obj)
        if k06 == "FAIL":
            return "definition", "C-0057 also counts capabilities ALL/SYS_ADMIN as privileged; cspm reports the same container under K8S-06 (FAIL there)"
    if cid == "K8S-07" and "Ingress" in kinds:
        return "not modelled", "exposure through an Ingress; cspm models Services only"
    if cid == "K8S-09" and obj[0] == "RoleBinding" and got == "FAIL":
        return "cspm stricter", "a RoleBinding to cluster-admin grants full control of its namespace; C-0185 checks cluster-wide bindings only"
    if cid == "K8S-10" and want == "PASS" and got == "FAIL":
        if any(k.startswith("Cilium") for k in kinds):
            return "not modelled", "Cilium network policies (CRDs) are not read; cspm also requires a default-deny policy"
        return "cspm stricter", "cspm requires a default-deny ingress policy; C-0206 accepts any NetworkPolicy"
    if cid == "K8S-13" and want == "FAIL" and got == "PASS":
        texts = "".join(open(f, encoding="utf-8", errors="replace").read() for f in glob.glob(os.path.join(input_dir, "*")))
        if "Localhost" in texts:
            return "definition", "a Localhost seccomp profile: allowed by Pod Security Standards (restricted), which K8S-13 follows; C-0210 (CIS) accepts RuntimeDefault only"
    return "unexplained", "to review"


report = {"regolibrary": "kubescape/regolibrary@63c927ff", "pairs": {}, "disagreements": [], "errors": []}
for cid, policy, rule, control, group, part in PAIRS:
    stats = defaultdict(int)
    for case in sorted(glob.glob(os.path.join(REGO, "rules", rule, "test", "*"))):
        if not os.path.isdir(case):
            continue
        input_dir = next((d for d in (os.path.join(case, "input"), os.path.join(case, "data", "input")) if os.path.isdir(d)), None)
        expected = load_expected(case)
        if input_dir is None or expected is None:
            continue
        name = os.path.basename(case)
        try:
            res = scan(input_dir)
        except Exception as ex:  # noqa: BLE001 - reported, not hidden
            report["errors"].append({"pair": cid, "case": name, "error": str(ex)})
            stats["case_errors"] += 1
            continue
        stats["cases"] += 1
        fails = flagged(expected, group)
        ours = verdicts(res, policy, group, part)
        for o in sorted(universe(res, group) | {f for f in fails if f[0] in {"Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"} and group in ("role", "binding")}, key=str):
            want = "FAIL" if o in fails else "PASS"
            got = ours.get(o, "NOT_EVALUATED")
            stats["objects"] += 1
            agree = (got == "FAIL") == (want == "FAIL")
            stats["agree"] += agree
            if want == "FAIL" and got == "FAIL": stats["tp"] += 1
            elif want != "FAIL" and got == "FAIL": stats["fp"] += 1
            elif want == "FAIL": stats["fn"] += 1
            if not agree:
                cat, why = explain(cid, name, o, want, got, res, input_dir)
                report["disagreements"].append({"pair": cid, "control": control, "case": name, "object": f"{o[0]}/{o[1]}",
                                                "kubescape": want, "cspm": got, "category": cat, "reason": why})
        missing = {f for f in fails if f not in universe(res, group) and group not in ("role", "binding")}
        for o in sorted(missing, key=str):
            stats["objects"] += 1
            stats["fn"] += 1
            report["disagreements"].append({"pair": cid, "control": control, "case": name, "object": f"{o[0]}/{o[1]}",
                                            "kubescape": "FAIL", "cspm": "NOT_IMPORTED", "category": "unexplained", "reason": "object not imported"})
    stats["precision"] = round(stats["tp"] / (stats["tp"] + stats["fp"]), 3) if stats["tp"] + stats["fp"] else None
    stats["recall"] = round(stats["tp"] / (stats["tp"] + stats["fn"]), 3) if stats["tp"] + stats["fn"] else None
    report["pairs"][cid] = {"policy": policy, "kubescape_rule": rule, "control": control, **stats}

tot = defaultdict(int)
for p in report["pairs"].values():
    for k in ("cases", "objects", "agree", "tp", "fp", "fn"):
        tot[k] += p.get(k, 0)
report["overall"] = dict(tot)
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT + ".json", "w", encoding="utf-8", newline="\n") as f:
    json.dump(report, f, indent=1)
lines = [f"# cspm Kubernetes rules against Kubescape's own test cases\n",
         f"Independent labels: the `expected.json` of each regolibrary test case (commit pinned in scripts/fetch_lab_tools.py).",
         f"Overall: {tot['cases']} test cases, {tot['objects']} labelled objects, agreement {tot['agree']}/{tot['objects']}, TP {tot['tp']}, FP {tot['fp']}, FN {tot['fn']}.\n",
         "| comparison | cspm | Kubescape rule (control) | cases | objects | agreement | TP | FP | FN | precision | recall |",
         "|---|---|---|---|---|---|---|---|---|---|---|"]
fmt = lambda v: "N/A" if v is None else f"{v:.3f}"
for cid, p in report["pairs"].items():
    lines.append(f"| {cid} | {p['policy']} | {p['kubescape_rule']} ({p['control']}) | {p.get('cases',0)} | {p.get('objects',0)} | "
                 f"{p.get('agree',0)}/{p.get('objects',0)} | {p.get('tp',0)} | {p.get('fp',0)} | {p.get('fn',0)} | {fmt(p['precision'])} | {fmt(p['recall'])} |")
cats = defaultdict(int)
for d in report["disagreements"]:
    cats[d["category"]] += 1
report["disagreement_categories"] = dict(cats)
lines.append("\nDisagreements by category: " + (", ".join(f"{k} {v}" for k, v in sorted(cats.items())) or "none") + ".")
lines.append("\n## Disagreements\n")
for d in report["disagreements"]:
    lines.append(f"- {d['pair']} ({d['control']}) `{d['case']}` {d['object']}: Kubescape {d['kubescape']}, cspm {d['cspm']} — **{d['category']}**: {d['reason']}")
if report["errors"]:
    lines.append("\n## Cases cspm could not import\n")
    for e in report["errors"]:
        lines.append(f"- {e['pair']} `{e['case']}`: {e['error']}")
with open(OUT + ".md", "w", encoding="utf-8", newline="\n") as f:
    f.write("\n".join(lines) + "\n")
print("\n".join(lines[:20]))
print(f"... {len(report['disagreements'])} disagreements, {len(report['errors'])} import errors")
