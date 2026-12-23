"""Compare cspm and Kubescape against the same Kubernetes Goat labels (E1).

Both tools ran on the same 11 manifest files; the labels were written and frozen
before either ran (lab/external/kubernetes-goat/labels.json). Only rules with an
equivalent Kubescape control (benchmarks/mapping.csv) are compared; a label without
a Kubescape result is counted as "no result", never as agreement. The total number
of rules of each tool is not compared.

Inputs:  labels.json, the cspm labels report (cspm labels ... --out), the Kubescape JSON report.
Outputs: benchmarks/results/goat-kubescape.json (+ .md) and a reduced copy of the
         Kubescape verdicts (resource, control, status) as evidence.
Run: python benchmarks/compare_kubescape.py LABELS CSPM_REPORT KUBESCAPE_JSON KUBESCAPE_VERSION
"""
import csv, hashlib, json, os, sys
from collections import defaultdict

labels_path, cspm_path, ks_path, ks_version = sys.argv[1:5]
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "results", "goat-kubescape")

labels = json.load(open(labels_path, encoding="utf-8"))
cspm = json.load(open(cspm_path, encoding="utf-8"))
ks = json.load(open(ks_path, encoding="utf-8"))
mapping = {r["cspm_rule"]: r for r in csv.DictReader(open(os.path.join(HERE, "mapping.csv"), encoding="utf-8"))}

# cspm status per case: the label unless the cspm report lists a mismatch.
cspm_status = {l["case_id"]: l["expected_status"] for l in labels["labels"]}
for m in cspm["mismatches"]:
    cspm_status[m["case_id"]] = m["got"]

# Kubescape verdicts per resource.
controls_of = {r["resourceID"]: {c["controlID"]: c["status"]["status"] for c in r["controls"]} for r in ks["results"]}
objects = []
reduced = []
for r in ks["resources"]:
    o = r["object"]
    md = o.get("metadata", {})
    ns = md.get("namespace") or ("" if o.get("kind") in ("Namespace", "ClusterRole", "ClusterRoleBinding") else "default")
    related = [(x.get("kind"), x.get("metadata", {}).get("namespace", ""), x.get("metadata", {}).get("name")) for x in o.get("relatedObjects", [])]
    ctrls = controls_of.get(r["resourceID"], {})
    objects.append({"kind": o.get("kind"), "namespace": ns, "name": md.get("name", o.get("name")), "related": related, "controls": ctrls})
    reduced.append({"kind": o.get("kind"), "namespace": ns, "name": md.get("name", o.get("name")),
                    "related": [f"{k}/{n}" for k, _, n in related], "controls": dict(sorted(ctrls.items()))})

def find(label):
    for o in objects:
        if o["kind"] == label["kind"] and o["name"] == label["name"] and (label["kind"] == "Namespace" or o["namespace"] == label["namespace"]):
            return o
    for o in objects:  # RBAC objects are reported inside a ServiceAccount resource
        for k, ns, n in o["related"]:
            if k == label["kind"] and n == label["name"] and (ns or label["namespace"]) == label["namespace"]:
                return o
    return None

STATUS = {"passed": "PASS", "failed": "FAIL", "skipped": "NOT_APPLICABLE", "irrelevant": "NOT_APPLICABLE"}

def verdict(obj, control_spec):
    sts = []
    for c in control_spec.split("+"):
        s = obj["controls"].get(c)
        if s is None:
            return None
        sts.append(STATUS.get(s, "ERROR"))
    if "FAIL" in sts:
        return "FAIL"
    if all(s == "PASS" for s in sts):
        return "PASS"
    return sts[0]

per_rule = defaultdict(lambda: {"cases": 0, "compared": 0, "no_result": 0, "cspm_agree": 0, "kubescape_agree": 0,
                                "cspm_tp": 0, "cspm_fp": 0, "cspm_fn": 0, "ks_tp": 0, "ks_fp": 0, "ks_fn": 0})
disagreements = []
for l in labels["labels"]:
    pid = l["policy_id"]
    m = mapping.get(pid, {})
    ctrl = m.get("kubescape_control", "")
    row = per_rule[pid]
    row["control"] = ctrl
    row["status"] = m.get("comparison_status", "")
    row["cases"] += 1
    if not ctrl or m.get("comparison_status") != "compared":
        continue
    obj = find(l)
    ksv = verdict(obj, ctrl) if obj else None
    if ksv is None:
        row["no_result"] += 1
        disagreements.append({"case_id": l["case_id"], "rule": pid, "object": f'{l["namespace"]}/{l["kind"]}/{l["name"]}',
                              "expected": l["expected_status"], "cspm": cspm_status[l["case_id"]], "kubescape": "NO_RESULT"})
        continue
    row["compared"] += 1
    exp, cs = l["expected_status"], cspm_status[l["case_id"]]
    row["cspm_agree"] += cs == exp
    row["kubescape_agree"] += ksv == exp
    for who, got in (("cspm", cs), ("ks", ksv)):
        if exp == "FAIL" and got == "FAIL": row[who + "_tp"] += 1
        elif exp != "FAIL" and got == "FAIL": row[who + "_fp"] += 1
        elif exp == "FAIL": row[who + "_fn"] += 1
    if ksv != exp or cs != exp:
        disagreements.append({"case_id": l["case_id"], "rule": pid, "object": f'{l["namespace"]}/{l["kind"]}/{l["name"]}',
                              "expected": exp, "cspm": cs, "kubescape": ksv})

def ratio(a, b):
    return None if b == 0 else round(a / b, 3)

tot = defaultdict(int)
for r in per_rule.values():
    for k in ("compared", "no_result", "cspm_agree", "kubescape_agree", "cspm_tp", "cspm_fp", "cspm_fn", "ks_tp", "ks_fp", "ks_fn"):
        tot[k] += r[k]
summary = {
    "labels": labels["version"], "labels_sha256": hashlib.sha256(open(labels_path, "rb").read()).hexdigest(),
    "source": labels["source"], "kubescape_version": ks_version, "kubescape_generation_time": ks.get("generationTime"),
    "cspm_policy_bundle": cspm["policy_bundle"],
    "compared_cases": tot["compared"], "no_result": tot["no_result"],
    "cspm": {"agreement": tot["cspm_agree"], "precision": ratio(tot["cspm_tp"], tot["cspm_tp"] + tot["cspm_fp"]), "recall": ratio(tot["cspm_tp"], tot["cspm_tp"] + tot["cspm_fn"])},
    "kubescape": {"agreement": tot["kubescape_agree"], "precision": ratio(tot["ks_tp"], tot["ks_tp"] + tot["ks_fp"]), "recall": ratio(tot["ks_tp"], tot["ks_tp"] + tot["ks_fn"])},
    "per_rule": dict(sorted(per_rule.items())), "disagreements": disagreements,
    "note": "Same input, labels frozen before both runs, equivalent controls only (benchmarks/mapping.csv). The labels and the cspm rules share an author; Kubescape implements its own rule text, so a disagreement can be a difference of definition rather than an error.",
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(summary, open(OUT + ".json", "w", encoding="utf-8", newline="\n"), indent=1)
json.dump({"kubescape_version": ks_version, "generationTime": ks.get("generationTime"), "resources": reduced},
          open(OUT + "-kubescape-verdicts.json", "w", encoding="utf-8", newline="\n"), indent=1)

f = lambda v: "N/A" if v is None else f"{v:.3f}"
md = [f"# Kubernetes Goat: cspm and Kubescape against the same labels\n",
      f"Labels `{summary['labels']}` (sha256 `{summary['labels_sha256'][:16]}...`; v1 written before both runs, v2 relabels one verdict after K8S-04 v2), Kubernetes Goat commit `{labels['source']['commit'][:12]}`, "
      f"Kubescape {ks_version}, cspm `{summary['cspm_policy_bundle']}`. Same 11 manifest files for both tools.\n",
      f"Compared verdicts: {tot['compared']} (labels without a Kubescape result: {tot['no_result']}).\n",
      f"- cspm: agreement {tot['cspm_agree']}/{tot['compared']}, precision {f(summary['cspm']['precision'])}, recall {f(summary['cspm']['recall'])}",
      f"- Kubescape: agreement {tot['kubescape_agree']}/{tot['compared']}, precision {f(summary['kubescape']['precision'])}, recall {f(summary['kubescape']['recall'])}\n",
      "| cspm rule | Kubescape control | status | labels | compared | no result | cspm agreement | Kubescape agreement |",
      "|---|---|---|---|---|---|---|---|"]
for pid, r in sorted(per_rule.items()):
    md.append(f"| {pid} | {r.get('control') or '-'} | {r.get('status')} | {r['cases']} | {r['compared']} | {r['no_result']} | {r['cspm_agree']}/{r['compared']} | {r['kubescape_agree']}/{r['compared']} |")
md.append("\n## Disagreements with the labels\n")
if not disagreements:
    md.append("None.")
for d in disagreements:
    md.append(f"- {d['case_id']} {d['rule']} `{d['object']}`: label {d['expected']}, cspm {d['cspm']}, Kubescape {d['kubescape']}")
md.append("\n" + summary["note"] + "\n")
open(OUT + ".md", "w", encoding="utf-8", newline="\n").write("\n".join(md) + "\n")
print("\n".join(md))
