"""cspm's AWS rules against Checkov's own test cases (independent labels).

Checkov's repository ships, for each check, test cases written by its authors: an
`example_<Check>/` Terraform directory with the resources expected to pass and to fail
(listed in `test_<Check>.py`), or inline resource configurations with the expected
result. Those labels were not written by the author of the cspm rules.

cspm reads Terraform *plans*, so every case is planned offline first, the way the
remediation runner does it (providers from the local mirror, fake static credentials,
skip-validation provider settings, nothing applied), then scanned with a comparison
baseline that declares everything private and deletion protection everywhere (Checkov's
checks have no notion of declared intent). Results are compared per Terraform address.

Run: python benchmarks/checkov_testcases.py
Needs: python scripts/fetch_terraform.py, python scripts/fetch_lab_tools.py checkov-tests,
       go build -o .tools/bin/cspm(.exe) ./cmd/cspm
"""
import ast, glob, json, os, re, shutil, subprocess, sys, tempfile
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTS = os.path.join(ROOT, ".tools", "external", "checkov-tests", "tests", "terraform", "checks", "resource", "aws")
EXE = ".exe" if os.name == "nt" else ""
TF = os.path.join(ROOT, ".tools", "terraform", "windows" if os.name == "nt" else "linux", "terraform" + EXE)
MIRROR = os.path.join(ROOT, ".tools", "tf-mirror")
CACHE = os.path.join(ROOT, ".tools", "tf-cache")
CSPM = os.path.join(ROOT, ".tools", "bin", "cspm" + EXE)
VENV_PY = os.path.join(ROOT, ".tools", "checkov-venv", "Scripts" if os.name == "nt" else "bin", "python" + EXE)
HCL_TO_PLAN = os.path.join(ROOT, "benchmarks", "hcl_to_plan.py")
BASELINE = os.path.join(ROOT, "benchmarks", "checkov-comparison-baseline.json")
OUT = os.path.join(ROOT, "benchmarks", "results", "checkov-testcases")

# (cspm policy, Checkov check id, Checkov class, resource types cspm evaluates for that rule)
PAIRS = [
    ("EC2-01", "CKV_AWS_88", "EC2PublicIP", {"aws_instance"}),
    ("EC2-02", "CKV_AWS_79", "IMDSv1Disabled", {"aws_instance"}),
    ("EC2-03", "CKV_AWS_3", "EBSEncryption", {"aws_ebs_volume"}),
    ("EC2-04", "CKV_AWS_24", "SecurityGroupUnrestrictedIngress22", {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}),
    ("EC2-04", "CKV_AWS_25", "SecurityGroupUnrestrictedIngress3389", {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}),
    ("EC2-04", "CKV_AWS_260", "SecurityGroupUnrestrictedIngress80", {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}),
    ("EC2-05", "CKV_AWS_23", "SecurityGroupRuleDescription", {"aws_security_group", "aws_security_group_rule"}),
    ("RDS-02", "CKV_AWS_16", "RDSEncryption", {"aws_db_instance"}),
    ("RDS-03", "CKV_AWS_133", "DBInstanceBackupRetentionPeriod", {"aws_db_instance"}),
    ("RDS-04", "CKV_AWS_293", "RDSInstanceDeletionProtection", {"aws_db_instance"}),
    ("IAM-01", "CKV_AWS_62", "IAMAdminPolicyDocument", {"aws_iam_policy", "aws_iam_role_policy"}),
    # coverage extension C1 (ADR-0011)
    ("KMS-01", "CKV_AWS_7", "KMSRotation", {"aws_kms_key"}),
    ("KMS-02", "CKV_AWS_33", "KMSKeyWildcardPrincipal", {"aws_kms_key"}),
    ("LAMBDA-01", "CKV_AWS_301", "LambdaFunctionIsNotPublic", {"aws_lambda_permission"}),
    ("LAMBDA-02", "CKV_AWS_258", "LambdaFunctionURLAuth", {"aws_lambda_function_url"}),
    ("SQS-01", "CKV_AWS_168", "SQSQueuePolicyAnyPrincipal", {"aws_sqs_queue", "aws_sqs_queue_policy"}),
    ("SQS-02", "CKV_AWS_27", "SQSQueueEncryption", {"aws_sqs_queue"}),
    ("SNS-01", "CKV_AWS_26", "SNSTopicEncryption", {"aws_sns_topic"}),
    ("SNS-02", "CKV_AWS_169", "SNSTopicPolicyAnyPrincipal", {"aws_sns_topic", "aws_sns_topic_policy"}),
    ("ELB-02", "CKV_AWS_131", "ALBDropHttpHeaders", {"aws_lb", "aws_alb"}),
    ("ELB-03", "CKV_AWS_91", "ELBv2AccessLogs", {"aws_lb", "aws_alb"}),
    ("ECR-02", "CKV_AWS_51", "ECRImmutableTags", {"aws_ecr_repository"}),
    ("ECR-03", "CKV_AWS_32", "ECRPolicy", {"aws_ecr_repository", "aws_ecr_repository_policy"}),
    ("EKS-01", "CKV_AWS_38", "EKSPublicAccessCIDR", {"aws_eks_cluster"}),
    ("EKS-01", "CKV_AWS_39", "EKSPublicAccess", {"aws_eks_cluster"}),
    ("EKS-03", "CKV_AWS_37", "EKSControlPlaneLogging", {"aws_eks_cluster"}),
    ("EC2-08", "CKV_AWS_106", "EBSDefaultEncryption", {"aws_ebs_encryption_by_default"}),
    # inline test cases (resource configuration + expected result), synthesized as Terraform
    ("S3-01", "CKV_AWS_53", "S3BlockPublicACLs", {"aws_s3_bucket_public_access_block"}),
    ("S3-01", "CKV_AWS_54", "S3BlockPublicPolicy", {"aws_s3_bucket_public_access_block"}),
    ("S3-01", "CKV_AWS_55", "S3IgnorePublicACLs", {"aws_s3_bucket_public_access_block"}),
    ("S3-01", "CKV_AWS_56", "S3RestrictPublicBuckets", {"aws_s3_bucket_public_access_block"}),
    ("DDB-01", "CKV_AWS_28", "DynamodbRecovery", {"aws_dynamodb_table"}),
    ("ECR-01", "CKV_AWS_163", "ECRImageScanning", {"aws_ecr_repository"}),
    ("EKS-02", "CKV_AWS_58", "EKSSecretsEncryption", {"aws_eks_cluster"}),
    ("CF-01", "CKV_AWS_34", "CloudfrontDistributionEncryption", {"aws_cloudfront_distribution"}),
    ("IAM-07", "CKV_AWS_10", "PasswordPolicyLength", {"aws_iam_account_password_policy"}),
    ("IAM-07", "CKV_AWS_13", "PasswordPolicyReuse", {"aws_iam_account_password_policy"}),
    ("ELB-01", "CKV_AWS_2", "ALBListenerHTTPS", {"aws_lb_listener", "aws_alb_listener"}),
]

# A child resource is judged on its parent: (parent type, reference attribute, parent
# attribute, a stub body for an inline case that declares no parent).
PARENTS = {
    "aws_s3_bucket_public_access_block": ("aws_s3_bucket", "bucket", "id", 'bucket = "cspm-ck-{n}"'),
    "aws_lb_listener": ("aws_lb", "load_balancer_arn", "arn", 'name = "ck-{n}"'),
    "aws_alb_listener": ("aws_lb", "load_balancer_arn", "arn", 'name = "ck-{n}"'),
    "aws_lambda_permission": ("aws_lambda_function", "function_name", "function_name", 'function_name = "ck-{n}"'),
    "aws_lambda_function_url": ("aws_lambda_function", "function_name", "function_name", 'function_name = "ck-{n}"'),
    "aws_sqs_queue_policy": ("aws_sqs_queue", "queue_url", "id", 'name = "ck-{n}"'),
    "aws_sns_topic_policy": ("aws_sns_topic", "arn", "arn", 'name = "ck-{n}"'),
    "aws_ecr_repository_policy": ("aws_ecr_repository", "repository", "name", 'name = "ck-{n}"'),
}
MAP_ATTRS = {"tags", "tags_all", "variables"}


def isolate_children(src_dir, types):
    """Give every child resource of a compared type its own parent stub, so that each
    child is judged alone (several Checkov cases often configure one shared parent,
    or a parent the fixture does not declare). Returns the number of children."""
    n = 0
    for path in glob.glob(os.path.join(src_dir, "*.tf")):
        lines = open(path, encoding="utf-8", errors="replace").read().split("\n")
        out, stubs, child = [], [], None
        for line in lines:
            m = re.match(r'\s*resource\s+"([a-z0-9_]+)"\s+"([^"]+)"\s*\{', line)
            if m and m.group(1) in PARENTS and m.group(1) in types:
                child = (m.group(1), re.sub(r"[^A-Za-z0-9_]", "_", m.group(2)))
            elif child and line.startswith("}"):
                child = None
            if child:
                ptype, attr, pattr, body = PARENTS[child[0]]
                if re.match(rf"\s*{attr}\s*=", line):
                    line = f"  {attr} = {ptype}.ck_{child[1]}.{pattr}"
                    stubs.append(f'resource "{ptype}" "ck_{child[1]}" {{\n  ' + body.format(n=child[1].replace("_", "-")[:24].lower()) + "\n}")
                    n += 1
            out.append(line)
        if stubs:
            open(path, "w", encoding="utf-8").write("\n".join(out) + "\n\n" + "\n\n".join(stubs) + "\n")
    return n


def hcl_value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, str):
        return json.dumps(v.replace("${", "$${"))
    if isinstance(v, list):
        return "[" + ", ".join(hcl_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(f"{json.dumps(k)} = {hcl_value(x)}" for k, x in v.items()) + "}"
    return "null"


def hcl_body(conf, indent="  "):
    """Checkov's parsed configuration (every value wrapped in a list) back to HCL."""
    out = []
    for k, v in conf.items():
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v) and k not in MAP_ATTRS:
            for blk in v:
                out += [f"{indent}{k} {{", *hcl_body(blk, indent + "  "), f"{indent}}}"]
            continue
        v = v[0] if isinstance(v, list) and len(v) == 1 else v
        out.append(f"{indent}{k} = {hcl_value(v)}")
    return out

PROVIDER = '''provider "aws" {
  region                      = "eu-central-1"
  access_key                  = "cspm-runner-not-a-key"
  secret_key                  = "cspm-runner-not-a-secret"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}
'''


def expected_sets(test_file):
    """passing/failing resource addresses from a test_<Check>.py (ast, not executed)."""
    tree = ast.parse(open(test_file, encoding="utf-8").read())
    out = {"PASS": set(), "FAIL": set()}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id.lower()
            if isinstance(node.value, (ast.Set, ast.List)) and ("passing" in name or "failing" in name):
                vals = {e.value for e in node.value.elts if isinstance(e, ast.Constant) and isinstance(e.value, str)}
                out["PASS" if "passing" in name else "FAIL"] |= vals
    return out


def inline_cases(test_file, rtype):
    """Inline (conf, expected) cases synthesized into one Terraform file."""
    tree = ast.parse(open(test_file, encoding="utf-8").read())
    blocks, exp = [], {}
    for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name.startswith("test")]:
        conf = expect = None
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
                try:
                    conf = ast.literal_eval(node.value)
                except ValueError:
                    conf = None
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "CheckResult":
                expect = {"PASSED": "PASS", "FAILED": "FAIL"}.get(node.attr)
        if conf is None or expect is None:
            continue
        name = re.sub(r"[^a-z0-9_]", "_", fn.name.lower())
        lines = []
        parent = PARENTS.get(rtype)
        stub = parent is not None and parent[3] is not None
        if stub:  # cspm evaluates the parent the child configures
            lines += [f'resource "{parent[0]}" "{name}" {{', "  " + parent[3].format(n=name.replace("_", "-")[:24]), "}", ""]
            conf = {k: v for k, v in conf.items() if k != parent[1]}
        lines.append(f'resource "{rtype}" "{name}" {{')
        if stub:
            lines.append(f"  {parent[1]} = {parent[0]}.{name}.{parent[2]}")
        lines += hcl_body(conf)
        lines.append("}")
        blocks.append("\n".join(lines))
        exp[f"{rtype}.{name}"] = expect
    return "\n\n".join(blocks) + "\n", exp


def plan(src_dir=None, hcl=None):
    tmp = tempfile.mkdtemp(prefix="cspm-ck-")
    mod = os.path.join(tmp, "m")
    if src_dir:
        shutil.copytree(src_dir, mod)
    else:
        os.makedirs(mod)
        open(os.path.join(mod, "main.tf"), "w", encoding="utf-8").write(hcl)
    has_provider = any(re.search(r'provider\s+"aws"', open(f, encoding="utf-8", errors="replace").read()) for f in glob.glob(os.path.join(mod, "*.tf")))
    if has_provider:
        open(os.path.join(mod, "cspm_override.tf"), "w").write(PROVIDER)
    else:
        open(os.path.join(mod, "cspm_provider.tf"), "w").write(PROVIDER)
    rc = os.path.join(tmp, "terraform.rc")
    open(rc, "w").write('provider_installation {\n  filesystem_mirror {\n    path = "%s"\n  }\n}\n' % MIRROR.replace("\\", "/"))
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE") if k in os.environ}
    env.update({"HOME": tmp, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1", "TF_CLI_CONFIG_FILE": rc,
                "AWS_EC2_METADATA_DISABLED": "true", "TF_PLUGIN_CACHE_DIR": CACHE, "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "true"})
    os.makedirs(CACHE, exist_ok=True)

    def run(*args):
        r = subprocess.run([TF, *args], cwd=mod, env=env, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"terraform {args[0]}: " + (r.stderr or r.stdout).strip().splitlines()[-1][:300] if (r.stderr or r.stdout).strip() else "failed")
        return r.stdout
    try:
        run("init", "-backend=false", "-input=false", "-no-color")
        run("plan", "-input=false", "-lock=false", "-refresh=false", "-no-color", "-out=tfplan")
        out = os.path.join(tmp, "plan.json")
        open(out, "w", encoding="utf-8").write(run("show", "-json", "tfplan"))
        return out, tmp
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def static_plan(src_dir):
    """Fallback when terraform cannot plan the fixture: a static plan from its HCL (hcl_to_plan.py)."""
    tmp = tempfile.mkdtemp(prefix="cspm-ck-")
    out = os.path.join(tmp, "plan.json")
    r = subprocess.run([VENV_PY, HCL_TO_PLAN, src_dir, out], capture_output=True, text=True)
    if r.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError("static plan: " + r.stderr.strip()[-300:])
    return out, tmp


def subjects(plan_json):
    """Expected address -> the address cspm judges: a public access block is judged on its bucket,
    a standalone security group rule on its group."""
    plan = json.load(open(plan_json, encoding="utf-8"))
    out = {}
    for r in (plan.get("configuration") or {}).get("root_module", {}).get("resources", []):
        ex = r.get("expressions") or {}
        key = {"aws_security_group_rule": "security_group_id", "aws_vpc_security_group_ingress_rule": "security_group_id"}.get(r["type"])
        parents = {"aws_security_group"}
        if r["type"] in PARENTS:
            key, parents = PARENTS[r["type"]][1], {PARENTS[r["type"]][0], "aws_alb"}
        if key and key in ex:
            for ref in ex[key].get("references", []):
                if ref.count(".") == 1 and ref.split(".")[0] in parents:
                    out[r["address"]] = ref
    return out


def scan(plan_json):
    out = plan_json + ".scan.json"
    r = subprocess.run([CSPM, "scan", "--fixture", plan_json, "--workspace", "checkov/cases", "--baseline", BASELINE,
                        "--at", "2026-12-15T00:00:00Z", "--format", "json", "--out", out], capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:300])
    res = json.load(open(out, encoding="utf-8"))
    for k in ("resources", "evaluations"):
        res[k] = res.get(k) or []
    return res


report = {"checkov_tests": "bridgecrewio/checkov@cff67cf3 (release 3.4.15)", "pairs": [], "disagreements": [], "errors": []}
tot = defaultdict(int)
for policy, check, cls, types in PAIRS:
    test_file = os.path.join(TESTS, f"test_{cls}.py")
    example = os.path.join(TESTS, f"example_{cls}")
    row = {"policy": policy, "check": check, "class": cls, "labelled": 0, "evaluated": 0, "agree": 0, "tp": 0, "fp": 0, "fn": 0,
           "not_modelled": 0, "unknown": 0}
    try:
        if os.path.isdir(example):
            exp_sets = expected_sets(test_file)
            expected = {a: "PASS" for a in exp_sets["PASS"]} | {a: "FAIL" for a in exp_sets["FAIL"]}
            with tempfile.TemporaryDirectory(prefix="cspm-ck-ex-") as work:
                src = os.path.join(work, "src")
                shutil.copytree(example, src)
                isolated = isolate_children(src, types)
                try:
                    plan_json, tmp = plan(src_dir=src)
                    row["method"] = "terraform plan"
                except RuntimeError as ex:
                    plan_json, tmp = static_plan(src)
                    row["method"] = "static plan (terraform: " + str(ex)[:60] + ")"
            if isolated:
                row["method"] += f"; {isolated} child resources each given their own parent stub"
        else:
            hcl, expected = inline_cases(test_file, sorted(types)[0])
            try:
                plan_json, tmp = plan(hcl=hcl)
                row["method"] = "terraform plan (synthesized from inline cases)"
            except RuntimeError as ex:
                with tempfile.TemporaryDirectory(prefix="cspm-ck-src-") as src:
                    open(os.path.join(src, "main.tf"), "w", encoding="utf-8").write(hcl)
                    plan_json, tmp = static_plan(src)
                row["method"] = "static plan of the synthesized cases (terraform: " + str(ex)[:60] + ")"
        res = scan(plan_json)
        subj = subjects(plan_json)
        shutil.rmtree(tmp, ignore_errors=True)
    except Exception as ex:  # noqa: BLE001 - reported
        report["errors"].append({"check": check, "class": cls, "error": str(ex)})
        report["pairs"].append(row | {"error": str(ex)[:200]})
        continue
    addr = {r["resource_key"]: (r.get("terraform") or {}).get("address") for r in res["resources"]}
    got = {}
    for e in res["evaluations"]:
        if e["policy_id"] == policy and addr.get(e["resource_key"]):
            a = addr[e["resource_key"]]
            # a security group with several rules: one cspm verdict for the group
            got[a] = e["status"]
    for a, want in sorted(expected.items()):
        row["labelled"] += 1
        rtype = a.split(".")[0]
        status = got.get(subj.get(a, a))
        if "[" in a or a.startswith("module."):
            row["not_modelled"] += 1
            report["disagreements"].append({"policy": policy, "check": check, "address": a, "checkov": want, "cspm": "NOT_EVALUATED",
                                            "category": "static plan", "reason": "count/for_each or module instance: a static plan cannot expand it (a real plan lists every instance)"})
            continue
        if rtype not in types or status is None:
            row["not_modelled"] += 1
            report["disagreements"].append({"policy": policy, "check": check, "address": a, "checkov": want,
                                            "cspm": "NOT_EVALUATED", "category": "not modelled",
                                            "reason": f"cspm does not evaluate {rtype} for {policy}" if rtype not in types
                                            else ("standalone rule attached to a security group not declared in the fixture (cspm judges the group)"
                                                  if rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule") else "resource not in the plan (count/for_each or module)")})
            continue
        row["evaluated"] += 1
        if status == "UNKNOWN":
            row["unknown"] += 1
        agree = (status == "FAIL") == (want == "FAIL")
        row["agree"] += agree
        if want == "FAIL" and status == "FAIL": row["tp"] += 1
        elif want == "PASS" and status == "FAIL": row["fp"] += 1
        elif want == "FAIL": row["fn"] += 1
        if not agree:
            report["disagreements"].append({"policy": policy, "check": check, "address": a, "checkov": want, "cspm": status,
                                            "category": "to review", "reason": ""})
    for k in ("labelled", "evaluated", "agree", "tp", "fp", "fn", "not_modelled", "unknown"):
        tot[k] += row[k]
    report["pairs"].append(row)

REVIEW = os.path.join(ROOT, "benchmarks", "checkov-testcases-review.json")
review = json.load(open(REVIEW, encoding="utf-8")) if os.path.exists(REVIEW) else {}
for d in report["disagreements"]:
    r = review.get(f"{d['check']} {d['address']}")
    if r and d["category"] == "to review":
        d["category"], d["reason"] = r["category"], r["reason"]
report["overall"] = dict(tot)
cats = defaultdict(int)
for d in report["disagreements"]:
    cats[d["category"]] += 1
report["disagreement_categories"] = dict(cats)
json.dump(report, open(OUT + ".json", "w", encoding="utf-8", newline="\n"), indent=1)
f = lambda a, b: "N/A" if b == 0 else f"{a / b:.3f}"
lines = ["# cspm AWS rules against Checkov's own test cases\n",
         "Independent labels: the passing/failing resources of Checkov's tests (bridgecrewio/checkov@cff67cf3, release 3.4.15),",
         "planned offline with terraform 1.17.3 and hashicorp/aws 5.80.0 from the local mirror, scanned with",
         "`benchmarks/checkov-comparison-baseline.json` (everything declared private, deletion protection everywhere).\n",
         f"Overall: {tot['labelled']} labelled resources, {tot['evaluated']} evaluated by the equivalent cspm rule, "
         f"agreement {tot['agree']}/{tot['evaluated']}, TP {tot['tp']}, FP {tot['fp']}, FN {tot['fn']}, "
         f"precision {f(tot['tp'], tot['tp'] + tot['fp'])}, recall {f(tot['tp'], tot['tp'] + tot['fn'])}; "
         f"{tot['not_modelled']} not evaluated by cspm (resource types it does not read for that rule), {tot['unknown']} UNKNOWN.\n",
         "Disagreements by category: " + (", ".join(f"{k} {v}" for k, v in sorted(cats.items())) or "none") + ".\n",
         "| cspm | Checkov check | labelled | evaluated | agreement | TP | FP | FN | not evaluated | UNKNOWN |",
         "|---|---|---|---|---|---|---|---|---|---|"]
for r in report["pairs"]:
    if "error" in r:
        lines.append(f"| {r['policy']} | {r['check']} {r['class']} | error: {r['error'][:80]} | | | | | | | |")
        continue
    lines.append(f"| {r['policy']} | {r['check']} {r['class']} | {r['labelled']} | {r['evaluated']} | {r['agree']}/{r['evaluated']} | {r['tp']} | {r['fp']} | {r['fn']} | {r['not_modelled']} | {r['unknown']} |")
lines.append("\nHow each case was planned: " + "; ".join(f"{r['check']} {r.get('method', '-')}" for r in report["pairs"]) + ".")
lines.append("\n## Disagreements\n")
for d in report["disagreements"]:
    lines.append(f"- {d['check']} `{d['address']}` ({d['policy']}): Checkov {d['checkov']}, cspm {d['cspm']} — **{d['category']}**{': ' + d['reason'] if d['reason'] else ''}")
open(OUT + ".md", "w", encoding="utf-8", newline="\n").write("\n".join(lines) + "\n")
print("\n".join(lines))
