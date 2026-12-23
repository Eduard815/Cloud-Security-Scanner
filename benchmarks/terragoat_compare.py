"""TerraGoat: cspm and Checkov against the same labels (written before either ran).

TerraGoat's AWS code reads `data.aws_caller_identity` and a remote backend, so it cannot
be planned without an AWS account: cspm scans a static plan of the code
(benchmarks/hcl_to_plan.py), Checkov scans the HCL directly. Both use the same
directory at the pinned commit. Standalone security group rules are judged on their
group by cspm; Checkov's results on those rules are folded into the group.

Run: python benchmarks/terragoat_compare.py [labels.json | labels-v2.json]   (default: labels-v2.json)
"""
import json, os, shutil, subprocess, sys, tempfile
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, ".tools", "external", "terragoat", "terraform", "aws")
LABEL_FILE = sys.argv[1] if len(sys.argv) > 1 else "labels-v2.json"
LABELS = os.path.join(ROOT, "lab", "external", "terragoat", LABEL_FILE)
EXE = ".exe" if os.name == "nt" else ""
VENV_PY = os.path.join(ROOT, ".tools", "checkov-venv", "Scripts" if os.name == "nt" else "bin", "python" + EXE)
CSPM = os.path.join(ROOT, ".tools", "bin", "cspm" + EXE)
BASELINE = os.path.join(ROOT, "benchmarks", "checkov-comparison-baseline.json")
OUT = os.path.join(ROOT, "benchmarks", "results", "terragoat" + ("" if LABEL_FILE == "labels.json" else "-" + LABEL_FILE[len("labels-"):-len(".json")]))

labels = json.load(open(LABELS, encoding="utf-8"))
tmp = tempfile.mkdtemp(prefix="cspm-tg-")
plan_json = os.path.join(tmp, "plan.json")
subprocess.run([VENV_PY, os.path.join(ROOT, "benchmarks", "hcl_to_plan.py"), SRC, plan_json], check=True)
scan_out = os.path.join(tmp, "scan.json")
subprocess.run([CSPM, "scan", "--fixture", plan_json, "--workspace", "terragoat/aws", "--baseline", BASELINE, "--at", "2026-12-15T00:00:00Z",
                "--format", "json", "--out", scan_out], check=True, capture_output=True)
res = json.load(open(scan_out, encoding="utf-8"))
addr = {r["resource_key"]: (r.get("terraform") or {}).get("address") for r in res.get("resources") or []}
cspm = {(addr.get(e["resource_key"]), e["policy_id"]): e["status"] for e in res.get("evaluations") or []}

plan = json.load(open(plan_json, encoding="utf-8"))
group_of = {}
for r in plan["configuration"]["root_module"]["resources"]:
    if r["type"] == "aws_security_group_rule":
        for ref in (r["expressions"].get("security_group_id") or {}).get("references", []):
            if ref.count(".") == 1:
                group_of[r["address"]] = ref
    if r["type"] == "aws_iam_role_policy":
        for ref in (r["expressions"].get("role") or {}).get("references", []):
            if ref.count(".") == 1 and ref.startswith("aws_iam_role."):
                group_of[r["address"]] = ref

checks = sorted({c for l in labels["labels"] for c in l["checkov"]})
ck = subprocess.run([VENV_PY, "-m", "checkov.main", "-d", SRC, "--framework", "terraform", "--check", ",".join(checks),
                     "-o", "json", "--quiet", "--skip-download", "--compact"], capture_output=True, text=True)
report_ck = json.loads(ck.stdout) if ck.stdout.strip().startswith(("{", "[")) else {}
if isinstance(report_ck, list):
    report_ck = next((r for r in report_ck if r.get("check_type") == "terraform"), {})
verdicts = defaultdict(set)  # (address, check) -> {"PASS","FAIL"}
for key, st in (("passed_checks", "PASS"), ("failed_checks", "FAIL")):
    for c in (report_ck.get("results") or {}).get(key, []):
        a = c["resource"]
        verdicts[(group_of.get(a, a), c["check_id"])].add(st)
ck_version = subprocess.run([VENV_PY, "-m", "checkov.main", "--version"], capture_output=True, text=True).stdout.strip()

rows, stats = [], {"cspm": defaultdict(int), "checkov": defaultdict(int)}
for l in labels["labels"]:
    want = l["expected_status"]
    got_c = cspm.get((l["address"], l["policy_id"]), "NOT_EVALUATED")
    vs = set().union(*[verdicts.get((l["address"], c), set()) for c in l["checkov"]])
    got_k = "FAIL" if "FAIL" in vs else ("PASS" if "PASS" in vs else "NO_RESULT")
    for tool, got in (("cspm", got_c), ("checkov", got_k)):
        s = stats[tool]
        s["labels"] += 1
        s["agree"] += got == want
        if want == "FAIL" and got == "FAIL": s["tp"] += 1
        elif want != "FAIL" and got == "FAIL": s["fp"] += 1
        elif want == "FAIL": s["fn"] += 1
    rows.append({**l, "cspm": got_c, "checkov_result": got_k})

summary = {"labels": labels["version"], "source": labels["source"], "checkov_version": ck_version, "cspm_bundle": res.get("policy_version"),
           "method": "cspm: static plan of the HCL (terraform cannot plan TerraGoat without an AWS account); Checkov: the HCL",
           "stats": {k: dict(v) for k, v in stats.items()}, "rows": rows}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
json.dump(summary, open(OUT + ".json", "w", encoding="utf-8", newline="\n"), indent=1)
f = lambda a, b: "N/A" if b == 0 else f"{a / b:.3f}"
lines = ["# TerraGoat: cspm and Checkov against the same labels\n",
         f"Labels `{labels['version']}` (written {labels['written_at']}, before either tool ran on TerraGoat; same author as the cspm rules), "
         f"TerraGoat `{labels['source']['commit'][:12]}` `terraform/aws`, Checkov {ck_version}, cspm `{res.get('policy_version')}`, "
         f"baseline `benchmarks/checkov-comparison-baseline.json`.\n", summary["method"] + ".\n",
         "| tool | labels | agreement | TP | FP | FN | precision | recall |", "|---|---|---|---|---|---|---|---|"]
for tool in ("cspm", "checkov"):
    s = stats[tool]
    lines.append(f"| {tool} | {s['labels']} | {s['agree']}/{s['labels']} | {s['tp']} | {s['fp']} | {s['fn']} | {f(s['tp'], s['tp'] + s['fp'])} | {f(s['tp'], s['tp'] + s['fn'])} |")
lines += ["", "| case | resource | rule | label | cspm | Checkov |", "|---|---|---|---|---|---|"]
for r in rows:
    lines.append(f"| {r['case_id']} | `{r['address']}` | {r['policy_id']} ({'+'.join(r['checkov'])}) | {r['expected_status']} | {r['cspm']} | {r['checkov_result']} |")
lines.append("\nA label of UNKNOWN means the code alone does not decide (an account-level default does, or a policy, permission or URL may be managed outside the code); Checkov has no UNKNOWN state.")
open(OUT + ".md", "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
shutil.rmtree(tmp, ignore_errors=True)
print("\n".join(lines))
