"""Frozen evaluation set eval-set-v3: eval-set-v2 plus cases for the 27 rules of the
coverage extension C1 (ADR-0011), labelled by the oracle below from the rule text
before the scanner ran. eval-set-v2 stays frozen. Derived from make_eval_set_v2.py:
the v2 oracle, records and labels are unchanged; only C1 branches, types and cases
are added.

Description of the v2 generator follows.

Frozen evaluation set eval-set-v2: eval-set-v1 with EC2-04 at version 2 (a CIDR
known at plan time decides FAIL even when the rule set is partly unknown), found by
comparing with Checkov's own test cases (benchmarks/results/checkov-testcases.md).
eval-set-v1 stays frozen; its EC2-04 cases are reported as stale. Derived from
make_eval_set.py: only the EC2-04 oracle, the versions and the new cases differ.

Original description of the v1 generator follows.

Frozen evaluation set v1 (SPEC §16): labelled cases with an oracle that is
independent of the scanner (this file never imports or runs the Rego rules).

Each case is a canonical record (as a collector or the plan importer emits it)
plus the policy it targets and the expected status, reason and evidence paths.
The oracle below re-implements the rule text of Annex A1 in Python; labels are
computed and committed BEFORE the scanner is run (see lab/expected/eval-set-v1.sha256).
The set is frozen: changing a label requires a new version (eval-set-v2) and a
journal entry in benchmarks/README.md. The development fixtures are separate
(policies/tests/fixtures).

Run: python lab/generate/make_eval_set.py   (deterministic, seed 20261208)
"""
import hashlib, json, os, random

SEED = 20261208
HERE = os.path.dirname(__file__)
OUT = os.path.join(HERE, "..", "expected", "eval-set-v3.json")
VERSIONS = {"EC2-04": 2}
A, R = "111122223333", "eu-central-1"
BPA = ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]
COVERAGE_RULES = {"IAM-06", "COVER-01"}

# ---- independent oracle (Annex A1 text) ---------------------------------------
# states: dict path -> KNOWN|UNKNOWN|ERROR|REDACTED ; vals: dict path -> value ; ctx: declarations

def need(states, fields):
    missing = [f for f in fields if states.get(f, "UNKNOWN") != "KNOWN"]
    return missing

def oracle(pid, typ, vals, states, ctx):
    src = ctx.get("source", "aws")
    if pid == "S3-01":
        if not ctx.get("declared_private"): return "NOT_APPLICABLE", []
        f = ["public_access_block." + x for x in BPA]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if all(vals[x] is True for x in f) else "FAIL"), f
    if pid == "S3-02":
        if not ctx.get("account_bpa_required"): return "NOT_APPLICABLE", []
        if need(states, BPA): return "UNKNOWN", BPA
        return ("PASS" if all(vals[x] is True for x in BPA) else "FAIL"), BPA
    if pid == "S3-03":
        if not ctx.get("declared_private"): return "NOT_APPLICABLE", []
        f = ["policy_status.is_public"]
        if need(states, f): return "UNKNOWN", f
        return ("FAIL" if vals[f[0]] else "PASS"), f
    if pid == "S3-04":
        if not ctx.get("critical"): return "NOT_APPLICABLE", []
        f = ["versioning.status"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] == "Enabled" else "FAIL"), f
    if pid == "S3-05":
        allowed = ctx.get("allowed_s3_encryption", [])
        if not allowed: return "NOT_APPLICABLE", []
        f = ["encryption.sse_algorithm", "encryption.source"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] in allowed else "FAIL"), f
    if pid == "S3-06":
        f = ["ownership.object_ownership"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] == "BucketOwnerEnforced" else "FAIL"), f
    if pid in ("S3-07", "EC2-06", "IAM-04", "RDS-05"):
        if not ctx.get("require_owner_tag"): return "NOT_APPLICABLE", []
        if need(states, ["tags"]): return "UNKNOWN", ["tags"]
        return ("PASS" if vals["tags"].get("owner") else "FAIL"), ["tags"]
    if pid == "EC2-01":
        if not ctx.get("declared_private"): return "NOT_APPLICABLE", []
        f = ["network.public_ip"]
        if need(states, f): return "UNKNOWN", f
        return ("FAIL" if vals[f[0]] else "PASS"), f
    if pid == "EC2-02":
        ep, tk = "metadata_options.http_endpoint", "metadata_options.http_tokens"
        if states.get(ep) == "KNOWN" and vals[ep] == "disabled": return "PASS", [ep]
        if need(states, [ep, tk]): return "UNKNOWN", [ep, tk]
        return ("PASS" if vals[tk] == "required" else "FAIL"), [ep, tk]
    if pid in ("EC2-03",):
        if need(states, ["encrypted"]): return "UNKNOWN", ["encrypted"]
        return ("PASS" if vals["encrypted"] else "FAIL"), ["encrypted"]
    if pid == "EC2-04":
        approved = ctx.get("approved_ingress_cidrs", [])
        if not approved: return "NOT_APPLICABLE", []
        import ipaddress
        def ok(c):
            n = ipaddress.ip_network(c, strict=False)
            return any(n.version == ipaddress.ip_network(a).version and n.subnet_of(ipaddress.ip_network(a)) for a in approved)
        if need(states, ["ingress"]):
            # v2: CIDRs known at plan time outside the approved list demonstrate the exposure.
            if states.get("known_ingress_cidrs") == "KNOWN" and any(not ok(c) for c in vals["known_ingress_cidrs"]):
                return "FAIL", ["ingress", "known_ingress_cidrs"]
            return "UNKNOWN", ["ingress"]
        bad = [c for r in vals["ingress"] for c in r.get("cidr_ipv4", []) + r.get("cidr_ipv6", []) if not ok(c)]
        return ("FAIL" if bad else "PASS"), ["ingress"]
    if pid == "EC2-05":
        if need(states, ["ingress", "egress"]): return "UNKNOWN", ["ingress", "egress"]
        bad = [r for d in ("ingress", "egress") for r in vals[d] if not r.get("description", "").strip()]
        return ("FAIL" if bad else "PASS"), ["ingress", "egress"]
    if pid == "EC2-07":
        if src == "terraform": return "NOT_APPLICABLE", []
        f = ["links.subnet", "links.security_groups"]
        if need(states, f): return "UNKNOWN", f
        if not ctx.get("refs_inventory_complete"): return "UNKNOWN", f
        return ("FAIL" if ctx.get("unresolved_refs") else "PASS"), f
    if pid == "IAM-01":
        def glob(doc):
            st = doc.get("Statement", [])
            st = st if isinstance(st, list) else [st]
            def arr(x): return x if isinstance(x, list) else [x]
            return any(s.get("Effect") == "Allow" and "*" in arr(s.get("Action", [])) and "*" in arr(s.get("Resource", [])) for s in st)
        if typ == "aws.iam.policy":
            if states.get("aws_managed") == "KNOWN" and vals["aws_managed"]: return "NOT_APPLICABLE", []
            f = ["aws_managed", "document"]
            if need(states, f): return "UNKNOWN", f
            return ("FAIL" if glob(vals["document"]) else "PASS"), f
        f = ["inline_policies", "attached_policy_arns"]
        if need(states, f): return "UNKNOWN", f
        bad = any(glob(p["document"]) for p in vals["inline_policies"]) or "arn:aws:iam::aws:policy/AdministratorAccess" in vals["attached_policy_arns"]
        return ("FAIL" if bad else "PASS"), f
    if pid == "IAM-02":
        if not ctx.get("require_boundary"): return "NOT_APPLICABLE", []
        f = ["permissions_boundary_arn"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] else "FAIL"), f
    if pid == "IAM-03":
        f = ["trust_policy"]
        if need(states, f): return "UNKNOWN", f
        allowed = ctx.get("allowed_trust_principal_types", ["Service"])
        trusted = set(ctx.get("trusted_account_ids", [])) | {ctx.get("account_id", "")}
        def bad_principals(s):
            p = s.get("Principal")
            if p == "*": return ["*"]
            out = []
            for t, v in (p or {}).items():
                vs = v if isinstance(v, list) else [v]
                for x in vs:
                    if t == "AWS":
                        acct = x if x.isdigit() else (x.split(":")[4] if x.startswith("arn:") else "")
                        if not ("AWS" in allowed and x != "*" and acct in trusted): out.append(x)
                    elif t not in allowed:
                        out.append(x)
            return out
        unc, cond = [], []
        for s in vals["trust_policy"].get("Statement", []):
            if s.get("Effect") != "Allow": continue
            acts = s.get("Action", []); acts = acts if isinstance(acts, list) else [acts]
            if not any(a.lower() in ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml", "sts:*", "*") for a in acts): continue
            (cond if s.get("Condition") else unc).extend(bad_principals(s))
        if unc: return "FAIL", f
        if cond: return "UNKNOWN", f
        return "PASS", f
    if pid == "IAM-05":
        if src == "terraform": return "NOT_APPLICABLE", []
        if states.get("aws_managed") != "KNOWN": return "UNKNOWN", ["aws_managed"]
        if vals["aws_managed"]: return "NOT_APPLICABLE", []
        f = ["default_version_id", "document"]
        return ("FAIL" if need(states, f) else "PASS"), f
    if pid == "IAM-06":
        if src == "terraform": return "NOT_APPLICABLE", []
        f = ["attached_policy_arns", "inline_policies"]
        return ("FAIL" if need(states, f) else "PASS"), f
    if pid == "RDS-01":
        if not ctx.get("declared_private"): return "NOT_APPLICABLE", []
        f = ["publicly_accessible"]
        if need(states, f): return "UNKNOWN", f
        return ("FAIL" if vals[f[0]] else "PASS"), f
    if pid == "RDS-02":
        f = ["storage_encrypted"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] else "FAIL"), f
    if pid == "RDS-03":
        m = ctx.get("min_backup_retention_days")
        if m is None: return "NOT_APPLICABLE", []
        f = ["backup_retention_period"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] >= m else "FAIL"), f
    if pid == "RDS-04":
        if not ctx.get("require_deletion_protection"): return "NOT_APPLICABLE", []
        f = ["deletion_protection"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals[f[0]] else "FAIL"), f
    if pid in ("CT-01", "CT-02", "CT-03"):
        flag, field = {"CT-01": ("designated_trail", "is_logging"), "CT-02": ("require_multi_region_trail", "is_multi_region_trail"),
                       "CT-03": ("require_log_file_validation", "log_file_validation_enabled")}[pid]
        if not ctx.get(flag): return "NOT_APPLICABLE", []
        if need(states, [field]): return "UNKNOWN", [field]
        return ("PASS" if vals[field] else "FAIL"), [field]
    # ---- C1 (ADR-0011), from the rule text
    def boolean(field, good=True):
        if need(states, [field]): return "UNKNOWN", [field]
        return ("PASS" if vals[field] is good else "FAIL"), [field]
    if pid in ("KMS-02", "LAMBDA-01", "SQS-01", "SNS-02", "ECR-03"):
        if ctx.get("declared_public"): return "NOT_APPLICABLE", []
        return boolean("policy_public", False)
    if pid == "KMS-01":
        sc = ["key_manager", "key_spec", "key_state"]
        if need(states, sc): return "UNKNOWN", sc
        if not (vals["key_manager"] == "CUSTOMER" and vals["key_spec"] == "SYMMETRIC_DEFAULT" and vals["key_state"] == "Enabled"): return "NOT_APPLICABLE", []
        return boolean("rotation_enabled")
    if pid == "LAMBDA-02":
        if ctx.get("declared_public"): return "NOT_APPLICABLE", []
        if need(states, ["url_auth_type"]): return "UNKNOWN", ["url_auth_type"]
        return ("FAIL" if vals["url_auth_type"] == "NONE" else "PASS"), ["url_auth_type"]
    simple = {"DDB-01": "point_in_time_recovery", "ECR-01": "scan_on_push", "EKS-02": "secrets_encryption", "EC2-08": "ebs_encryption_by_default",
              "GD-01": "enabled", "IAM-08": "root_mfa_enabled"}
    if pid in simple: return boolean(simple[pid])
    if pid == "IAM-09": return boolean("root_access_keys_present", False)
    if pid == "SQS-02":
        f = ["sse_sqs_enabled", "kms_master_key_id"]
        if need(states, f): return "UNKNOWN", f
        return ("FAIL" if vals[f[0]] is False and vals[f[1]] == "" else "PASS"), f
    if pid == "SNS-01":
        if need(states, ["kms_master_key_id"]): return "UNKNOWN", ["kms_master_key_id"]
        return ("PASS" if vals["kms_master_key_id"] != "" else "FAIL"), ["kms_master_key_id"]
    if pid in ("ELB-01", "ELB-02", "ELB-03"):
        if need(states, ["type"]): return "UNKNOWN", ["type"]
        t = vals["type"]
        if pid in ("ELB-01", "ELB-02") and t != "application": return "NOT_APPLICABLE", []
        if pid == "ELB-03" and t == "gateway": return "NOT_APPLICABLE", []
        field = {"ELB-01": "listeners", "ELB-02": "drop_invalid_header_fields", "ELB-03": "access_logs_enabled"}[pid]
        if need(states, [field]): return "UNKNOWN", ["type", field]
        if pid == "ELB-01":
            bad = [l for l in vals[field] if l["protocol"] == "HTTP" and l.get("redirects_to_https") is not True]
            return ("FAIL" if bad else "PASS"), ["type", field]
        return ("PASS" if vals[field] is True else "FAIL"), ["type", field]
    if pid == "ECR-02":
        if need(states, ["image_tag_mutability"]): return "UNKNOWN", ["image_tag_mutability"]
        return ("PASS" if vals["image_tag_mutability"] in ("IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION") else "FAIL"), ["image_tag_mutability"]
    if pid == "EKS-01":
        f = ["endpoint_public_access", "public_access_cidrs"]
        if need(states, f): return "UNKNOWN", f
        open_ = vals[f[0]] is True and any(c in ("0.0.0.0/0", "::/0") for c in vals[f[1]])
        return ("FAIL" if open_ else "PASS"), f
    if pid == "EKS-03":
        req = ctx.get("eks_required_log_types") or []
        if not req: return "NOT_APPLICABLE", []
        if need(states, ["enabled_log_types"]): return "UNKNOWN", ["enabled_log_types"]
        return ("FAIL" if any(t not in vals["enabled_log_types"] for t in req) else "PASS"), ["enabled_log_types"]
    if pid == "IAM-07":
        f = ["exists", "minimum_password_length", "password_reuse_prevention"]
        if need(states, f): return "UNKNOWN", f
        weak = vals["exists"] is False or vals["minimum_password_length"] < ctx["min_password_length"] or vals["password_reuse_prevention"] < ctx["min_password_reuse_prevention"]
        return ("FAIL" if weak else "PASS"), f
    if pid == "IAM-10":
        if need(states, ["console_access"]): return "UNKNOWN", ["console_access"]
        if vals["console_access"] is False: return "NOT_APPLICABLE", []
        if need(states, ["mfa_device_count"]): return "UNKNOWN", ["console_access", "mfa_device_count"]
        return ("FAIL" if vals["mfa_device_count"] == 0 else "PASS"), ["console_access", "mfa_device_count"]
    if pid == "IAM-11":
        if need(states, ["access_keys"]): return "UNKNOWN", ["access_keys"]
        active = [k for k in vals["access_keys"] if k["status"] == "Active"]
        if not active: return "NOT_APPLICABLE", []
        if any(k["age_days"] > ctx["max_access_key_age_days"] for k in active): return "FAIL", ["access_keys"]
        if any(k["age_days"] < 0 for k in active): return "UNKNOWN", ["access_keys"]
        return "PASS", ["access_keys"]
    if pid == "CFG-01":
        f = ["recording", "all_supported"]
        if need(states, f): return "UNKNOWN", f
        return ("PASS" if vals["recording"] is True and vals["all_supported"] is True else "FAIL"), f
    if pid == "CF-01":
        if need(states, ["viewer_protocol_policies"]): return "UNKNOWN", ["viewer_protocol_policies"]
        return ("FAIL" if "allow-all" in vals["viewer_protocol_policies"] else "PASS"), ["viewer_protocol_policies"]
    raise ValueError(pid)

# ---- case construction --------------------------------------------------------
# The default baseline (policies/catalog/baseline.default.json) determines context:
BASE = {"require_owner_tag": True, "account_bpa_required": True, "approved_ingress_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        "allowed_s3_encryption": ["AES256", "aws:kms", "aws:kms:dsse"], "allowed_trust_principal_types": ["Service"], "trusted_account_ids": [],
        "min_backup_retention_days": 7, "require_log_file_validation": True,
        "min_password_length": 14, "min_password_reuse_prevention": 24, "max_access_key_age_days": 90, "eks_required_log_types": ["audit"]}

def flat(d, prefix=""):
    out = {}
    for k, v in d.items():
        p = prefix + k
        if isinstance(v, dict) and k not in ("tags", "trust_policy", "document"):
            out.update(flat(v, p + "."))
        else:
            out[p] = v
    return out

SCHEMA = {  # canonical leaf fields per type (mirror of the documented schema, used to compute states)
    "aws.s3.bucket": ["name", "public_access_block." + BPA[0], "public_access_block." + BPA[1], "public_access_block." + BPA[2], "public_access_block." + BPA[3],
                      "policy_status.is_public", "versioning.status", "encryption.sse_algorithm", "encryption.source", "ownership.object_ownership", "tags"],
    "aws.s3.account_public_access_block": BPA,
    "aws.ec2.instance": ["network.public_ip", "metadata_options.http_tokens", "metadata_options.http_endpoint", "links.subnet", "links.security_groups", "tags"],
    "aws.ec2.volume": ["encrypted", "tags"],
    "aws.ec2.security_group": ["ingress", "egress", "known_ingress_cidrs", "tags"],
    "aws.iam.role": ["role_name", "path", "trust_policy", "permissions_boundary_arn", "attached_policy_arns", "inline_policies", "tags"],
    "aws.iam.policy": ["aws_managed", "default_version_id", "document"],
    "aws.rds.instance": ["publicly_accessible", "storage_encrypted", "backup_retention_period", "deletion_protection", "tags"],
    "aws.cloudtrail.trail": ["name", "is_logging", "is_multi_region_trail", "log_file_validation_enabled"],
    # C1
    "aws.kms.key": ["key_manager", "key_spec", "key_state", "rotation_enabled", "policy_public"],
    "aws.lambda.function": ["function_name", "policy_public", "url_auth_type"],
    "aws.dynamodb.table": ["table_name", "point_in_time_recovery"],
    "aws.sqs.queue": ["queue_name", "policy_public", "sse_sqs_enabled", "kms_master_key_id"],
    "aws.sns.topic": ["name", "policy_public", "kms_master_key_id"],
    "aws.elbv2.load_balancer": ["name", "type", "scheme", "drop_invalid_header_fields", "access_logs_enabled", "listeners"],
    "aws.ecr.repository": ["name", "scan_on_push", "image_tag_mutability", "policy_public"],
    "aws.eks.cluster": ["name", "endpoint_public_access", "public_access_cidrs", "secrets_encryption", "enabled_log_types"],
    "aws.iam.password_policy": ["exists", "minimum_password_length", "password_reuse_prevention"],
    "aws.iam.account_summary": ["root_mfa_enabled", "root_access_keys_present"],
    "aws.iam.user": ["user_name", "console_access", "mfa_device_count", "access_keys"],
    "aws.ec2.account_settings": ["ebs_encryption_by_default"],
    "aws.guardduty.region_status": ["enabled"],
    "aws.config.region_status": ["recording", "all_supported"],
    "aws.cloudfront.distribution": ["id", "viewer_protocol_policies"],
}
BOOL = {"public_access_block." + b for b in BPA} | set(BPA) | {"policy_status.is_public", "network.public_ip", "encrypted", "aws_managed",
        "publicly_accessible", "storage_encrypted", "deletion_protection", "is_logging", "is_multi_region_trail", "log_file_validation_enabled",
        "rotation_enabled", "policy_public", "point_in_time_recovery", "sse_sqs_enabled", "drop_invalid_header_fields", "access_logs_enabled",
        "scan_on_push", "endpoint_public_access", "secrets_encryption", "exists", "root_mfa_enabled", "root_access_keys_present",
        "console_access", "ebs_encryption_by_default", "enabled", "recording", "all_supported"}

def states_of(typ, data, errors, unknown):
    fv = flat(data)
    st = {}
    for f in SCHEMA[typ]:
        if f in errors: st[f] = "ERROR"
        elif any(f == u or f.startswith(u + ".") for u in unknown): st[f] = "UNKNOWN"
        elif f not in fv or fv[f] is None: st[f] = "UNKNOWN"
        elif f in BOOL and not isinstance(fv[f], bool): st[f] = "ERROR"   # normalizer rejects wrong types
        else: st[f] = "KNOWN"
    return fv, st

def ctx_for(typ, data, source, overrides):
    tags = data.get("tags") or {}
    c = dict(BASE); c["source"] = source; c["account_id"] = A if source == "aws" else ""
    c["declared_private"] = tags.get("cspm:visibility") == "private"
    c["declared_public"] = tags.get("cspm:visibility") == "public"
    c["critical"] = tags.get("cspm:criticality") == "critical"
    c["require_deletion_protection"] = c["critical"]
    c["require_boundary"] = typ == "aws.iam.role" and (data.get("path", "").startswith("/workload/") or tags.get("cspm:require-boundary") == "true")
    c["designated_trail"] = typ == "aws.cloudtrail.trail" and data.get("name") == "org-trail"
    c["require_multi_region_trail"] = c["designated_trail"]
    c["refs_inventory_complete"] = False; c["unresolved_refs"] = []
    c.update(overrides)
    return c

cases = []
def add(pid, typ, data, label, source="aws", errors=(), unknown=(), overrides=None):
    cid = f"ev1-{len(cases)+1:03d}"
    fv, st = states_of(typ, data, set(errors), list(unknown))
    ctx = ctx_for(typ, data, source, overrides or {})
    status, fields = oracle(pid, typ, fv, st, ctx)
    rec = {"provider": "terraform" if source == "terraform" else "aws", "scope_id": A if source == "aws" else "eval/ws", "region": R,
           "type": typ, "native_id": f"{cid}-{typ.split('.')[-1]}", "name": label, "data": data, "unknown": list(unknown),
           "field_errors": {e: "AccessDenied" for e in errors}, "collector": "eval", "operation": "eval", "observed_at": "2026-12-01T00:00:00Z"}
    if source == "terraform":
        rec["resource_key"] = f"terraform:eval/ws:{cid}"
    cases.append({"case_id": cid, "source": source, "type": typ, "policy_id": pid, "policy_version": VERSIONS.get(pid, 1), "expected_status": status,
                  "reason": label, "evidence_paths": fields, "coverage_rule": pid in COVERAGE_RULES,
                  "context_overrides": overrides or {}, "record": rec})

def bucket(**kw):
    d = {"name": "b", "public_access_block": {b: True for b in BPA}, "policy_status": {"is_public": False}, "versioning": {"status": "Enabled"},
         "encryption": {"sse_algorithm": "AES256", "source": "aws_default"}, "ownership": {"object_ownership": "BucketOwnerEnforced"},
         "tags": {"owner": "data", "cspm:visibility": "private", "cspm:criticality": "critical"}}
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d

DROP = object()
priv = {"owner": "data", "cspm:visibility": "private", "cspm:criticality": "critical"}

# S3-01
add("S3-01", "aws.s3.bucket", bucket(), "private bucket, all four flags on")
add("S3-01", "aws.s3.bucket", bucket(public_access_block={**{b: True for b in BPA}, "restrict_public_buckets": False}), "restrict_public_buckets off")
add("S3-01", "aws.s3.bucket", bucket(public_access_block={b: False for b in BPA}), "no flag on")
add("S3-01", "aws.s3.bucket", bucket(public_access_block=DROP), "BPA not observed")
add("S3-01", "aws.s3.bucket", bucket(), "BPA read denied", errors=["public_access_block.block_public_policy"])
add("S3-01", "aws.s3.bucket", bucket(tags={"owner": "web", "cspm:visibility": "public"}), "declared public bucket")
add("S3-01", "aws.s3.bucket", bucket(tags={"owner": "x"}), "undeclared bucket")
add("S3-01", "aws.s3.bucket", bucket(public_access_block={**{b: True for b in BPA}, "ignore_public_acls": "true"}), "flag with wrong type")
add("S3-01", "aws.s3.bucket", bucket(public_access_block={b: True for b in BPA}), "terraform: flags on", source="terraform")
add("S3-01", "aws.s3.bucket", bucket(public_access_block=DROP), "terraform: BPA not managed in plan", source="terraform", unknown=["public_access_block"])
# S3-02
acct = lambda v: {b: v for b in BPA}
add("S3-02", "aws.s3.account_public_access_block", acct(True), "account BPA complete")
add("S3-02", "aws.s3.account_public_access_block", {**acct(True), "block_public_policy": False}, "account BPA partial")
add("S3-02", "aws.s3.account_public_access_block", {}, "account BPA unreadable", errors=BPA)
add("S3-02", "aws.s3.account_public_access_block", acct(False), "account BPA not configured")
# S3-03
add("S3-03", "aws.s3.bucket", bucket(), "policy not public")
add("S3-03", "aws.s3.bucket", bucket(policy_status={"is_public": True}), "policy public on private bucket")
add("S3-03", "aws.s3.bucket", bucket(policy_status=DROP), "policy status unknown")
add("S3-03", "aws.s3.bucket", bucket(policy_status={"is_public": True}, tags={"cspm:visibility": "public"}), "public bucket by design")
add("S3-03", "aws.s3.bucket", bucket(), "policy status denied", errors=["policy_status.is_public"])
# S3-04
add("S3-04", "aws.s3.bucket", bucket(), "critical, versioning enabled")
add("S3-04", "aws.s3.bucket", bucket(versioning={"status": "Suspended"}), "suspended is not enabled")
add("S3-04", "aws.s3.bucket", bucket(versioning={"status": "Disabled"}), "never enabled")
add("S3-04", "aws.s3.bucket", bucket(versioning=DROP), "versioning unknown")
add("S3-04", "aws.s3.bucket", bucket(versioning={"status": "Disabled"}, tags={"owner": "x", "cspm:visibility": "private"}), "not critical")
# S3-05
add("S3-05", "aws.s3.bucket", bucket(), "AWS default SSE-S3 is encryption")
add("S3-05", "aws.s3.bucket", bucket(encryption={"sse_algorithm": "aws:kms", "source": "explicit"}), "KMS")
add("S3-05", "aws.s3.bucket", bucket(encryption={"sse_algorithm": "NONE", "source": "explicit"}), "algorithm outside baseline")
add("S3-05", "aws.s3.bucket", bucket(encryption=DROP), "encryption unreadable", errors=["encryption.sse_algorithm", "encryption.source"])
add("S3-05", "aws.s3.bucket", bucket(), "baseline requires KMS", overrides={"allowed_s3_encryption": ["aws:kms"]})
# S3-06
add("S3-06", "aws.s3.bucket", bucket(), "bucket owner enforced")
add("S3-06", "aws.s3.bucket", bucket(ownership={"object_ownership": "ObjectWriter"}), "ACLs enabled")
add("S3-06", "aws.s3.bucket", bucket(ownership={"object_ownership": "NOT_CONFIGURED"}), "ownership controls absent")
add("S3-06", "aws.s3.bucket", bucket(ownership=DROP), "ownership not observable", source="terraform")
add("S3-06", "aws.s3.bucket", bucket(ownership={"object_ownership": "BucketOwnerPreferred"}), "owner preferred")
# S3-07
add("S3-07", "aws.s3.bucket", bucket(), "owner tag present")
add("S3-07", "aws.s3.bucket", bucket(tags={"cspm:visibility": "private"}), "owner tag missing")
add("S3-07", "aws.s3.bucket", bucket(tags={"owner": ""}), "owner tag empty")
add("S3-07", "aws.s3.bucket", bucket(tags=DROP), "tags unreadable", errors=["tags"])
add("S3-07", "aws.s3.bucket", bucket(tags={}), "not required by baseline", overrides={"require_owner_tag": False})

def inst(**kw):
    d = {"network": {"public_ip": False}, "metadata_options": {"http_tokens": "required", "http_endpoint": "enabled"},
         "links": {"subnet": f"aws:{A}:{R}:aws.ec2.subnet:s-1", "security_groups": [f"aws:{A}:{R}:aws.ec2.security_group:sg-1"]},
         "tags": {"owner": "app", "cspm:visibility": "private"}}
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d

# EC2-01
add("EC2-01", "aws.ec2.instance", inst(), "private instance without public IP")
add("EC2-01", "aws.ec2.instance", inst(network={"public_ip": True}), "private instance with public IP")
add("EC2-01", "aws.ec2.instance", inst(network=DROP), "public IP unknown (computed in plan)", source="terraform", unknown=["network.public_ip"])
add("EC2-01", "aws.ec2.instance", inst(network={"public_ip": True}, tags={"owner": "web"}), "undeclared web instance")
# EC2-02
add("EC2-02", "aws.ec2.instance", inst(), "IMDSv2 required")
add("EC2-02", "aws.ec2.instance", inst(metadata_options={"http_tokens": "optional", "http_endpoint": "enabled"}), "IMDSv1 allowed")
add("EC2-02", "aws.ec2.instance", inst(metadata_options={"http_tokens": "optional", "http_endpoint": "disabled"}), "IMDS disabled")
add("EC2-02", "aws.ec2.instance", inst(metadata_options=DROP), "metadata options computed in plan", source="terraform", unknown=["metadata_options"])
add("EC2-02", "aws.ec2.instance", inst(metadata_options={"http_endpoint": "enabled"}), "tokens unknown with endpoint enabled")
add("EC2-02", "aws.ec2.instance", inst(), "metadata options denied", errors=["metadata_options.http_tokens", "metadata_options.http_endpoint"])
# EC2-03
add("EC2-03", "aws.ec2.volume", {"encrypted": True, "tags": {}}, "encrypted volume")
add("EC2-03", "aws.ec2.volume", {"encrypted": False, "tags": {}}, "unencrypted volume")
add("EC2-03", "aws.ec2.volume", {"tags": {}}, "root device encryption computed", source="terraform", unknown=["encrypted"])
add("EC2-03", "aws.ec2.volume", {"encrypted": "false", "tags": {}}, "string instead of bool")
def rule(c4=(), c6=(), desc="d", src=()): return {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": list(c4), "cidr_ipv6": list(c6), "source_security_group_ids": list(src), "description": desc}
def sg(ing, eg=None): return {"ingress": ing, "egress": eg if eg is not None else [rule(["10.0.0.0/8"])], "tags": {"owner": "net"}}
# EC2-04
add("EC2-04", "aws.ec2.security_group", sg([rule(["10.1.0.0/16"])]), "ingress inside approved ranges")
add("EC2-04", "aws.ec2.security_group", sg([rule(["0.0.0.0/0"])]), "IPv4 open to the internet")
add("EC2-04", "aws.ec2.security_group", sg([rule(c6=["::/0"])]), "IPv6 open to the internet")
add("EC2-04", "aws.ec2.security_group", sg([rule(src=["sg-2"])]), "only security-group sources")
add("EC2-04", "aws.ec2.security_group", sg([rule(["10.0.0.0/7"])]), "range wider than approved")
add("EC2-04", "aws.ec2.security_group", {"egress": [], "tags": {}}, "ingress unknown", unknown=["ingress"])
add("EC2-04", "aws.ec2.security_group", sg([rule(["203.0.113.0/24"])]), "no baseline", overrides={"approved_ingress_cidrs": []})
add("EC2-04", "aws.ec2.security_group", sg([rule(["192.168.4.0/24"]), rule(["172.31.0.0/16"])]), "two private ranges")
# v2 additions: a rule set partly unknown at plan time (a referenced group id) with known CIDRs
add("EC2-04", "aws.ec2.security_group", {"egress": [], "tags": {}, "known_ingress_cidrs": ["0.0.0.0/0"]}, "plan: open CIDR known, other rule parts unknown", source="terraform", unknown=["ingress"])
add("EC2-04", "aws.ec2.security_group", {"egress": [], "tags": {}, "known_ingress_cidrs": ["10.4.0.0/16"]}, "plan: only approved CIDRs known, other parts unknown", source="terraform", unknown=["ingress"])
add("EC2-04", "aws.ec2.security_group", {"egress": [], "tags": {}, "known_ingress_cidrs": []}, "plan: no CIDR known, rule set unknown", source="terraform", unknown=["ingress"])
# EC2-05
add("EC2-05", "aws.ec2.security_group", sg([rule(["10.0.0.0/8"])]), "every rule described")
add("EC2-05", "aws.ec2.security_group", sg([rule(["10.0.0.0/8"], desc="")]), "ingress rule without description")
add("EC2-05", "aws.ec2.security_group", sg([rule(["10.0.0.0/8"])], [rule(["0.0.0.0/0"], desc="  ")]), "blank egress description")
add("EC2-05", "aws.ec2.security_group", sg([], []), "no rules at all")
add("EC2-05", "aws.ec2.security_group", {"ingress": [], "tags": {}}, "egress unreadable", errors=["egress"])
# EC2-06
add("EC2-06", "aws.ec2.instance", inst(), "owner tag present")
add("EC2-06", "aws.ec2.instance", inst(tags={"Name": "x"}), "owner tag missing")
add("EC2-06", "aws.ec2.instance", inst(tags=DROP), "tags unknown", unknown=["tags"])
# EC2-07
add("EC2-07", "aws.ec2.instance", inst(), "references resolve", overrides={"refs_inventory_complete": True, "unresolved_refs": []})
add("EC2-07", "aws.ec2.instance", inst(), "security group missing from complete inventory", overrides={"refs_inventory_complete": True, "unresolved_refs": ["sg-1"]})
add("EC2-07", "aws.ec2.instance", inst(), "EC2 inventory partial", overrides={"refs_inventory_complete": False, "unresolved_refs": ["sg-1"]})
add("EC2-07", "aws.ec2.instance", inst(), "terraform plan", source="terraform")

admin = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
admin_list = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]}
narrow = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}
s3all = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
deny_all = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
ec2trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
def role(**kw):
    d = {"role_name": "r", "path": "/", "trust_policy": ec2trust, "permissions_boundary_arn": "", "attached_policy_arns": [], "inline_policies": [], "tags": {"owner": "app"}}
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d
def pol(doc, managed=False, ver="v1"): return {"aws_managed": managed, "default_version_id": ver, "document": doc}
# IAM-01
add("IAM-01", "aws.iam.role", role(), "role without policies")
add("IAM-01", "aws.iam.role", role(inline_policies=[{"name": "all", "document": admin}]), "inline admin policy")
add("IAM-01", "aws.iam.role", role(inline_policies=[{"name": "all", "document": admin_list}]), "inline admin policy (arrays)")
add("IAM-01", "aws.iam.role", role(attached_policy_arns=["arn:aws:iam::aws:policy/AdministratorAccess"]), "AdministratorAccess attached")
add("IAM-01", "aws.iam.role", role(inline_policies=[{"name": "s3", "document": s3all}]), "service wildcard is not global")
add("IAM-01", "aws.iam.role", role(inline_policies=DROP), "inline policies unreadable", errors=["inline_policies"])
add("IAM-01", "aws.iam.policy", pol(admin), "customer policy grants *:*")
add("IAM-01", "aws.iam.policy", pol(narrow), "narrow customer policy")
add("IAM-01", "aws.iam.policy", pol(admin, managed=True), "AWS-managed policy")
add("IAM-01", "aws.iam.policy", pol(deny_all), "deny-all is not an allow")
add("IAM-01", "aws.iam.policy", {"aws_managed": False}, "policy document unknown in plan", source="terraform", unknown=["document"])
# IAM-02
add("IAM-02", "aws.iam.role", role(path="/workload/"), "workload role without boundary")
add("IAM-02", "aws.iam.role", role(path="/workload/", permissions_boundary_arn=f"arn:aws:iam::{A}:policy/b"), "workload role with boundary")
add("IAM-02", "aws.iam.role", role(), "boundary not required")
add("IAM-02", "aws.iam.role", role(path="/workload/", permissions_boundary_arn=DROP), "boundary unreadable", errors=["permissions_boundary_arn"])
add("IAM-02", "aws.iam.role", role(tags={"owner": "x", "cspm:require-boundary": "true"}), "required by tag, missing")
# IAM-03
def trust(principal, cond=None, action="sts:AssumeRole"):
    s = {"Effect": "Allow", "Principal": principal, "Action": action}
    if cond: s["Condition"] = cond
    return {"Version": "2012-10-17", "Statement": [s]}
add("IAM-03", "aws.iam.role", role(), "service principal")
add("IAM-03", "aws.iam.role", role(trust_policy=trust("*")), "anyone may assume")
add("IAM-03", "aws.iam.role", role(trust_policy=trust({"AWS": "arn:aws:iam::999988887777:root"})), "foreign account")
add("IAM-03", "aws.iam.role", role(trust_policy=trust({"AWS": "arn:aws:iam::999988887777:root"}, {"StringEquals": {"sts:ExternalId": "x"}})), "foreign account with external id")
add("IAM-03", "aws.iam.role", role(trust_policy=trust({"Federated": "arn:aws:iam::111122223333:oidc-provider/x"}, None, "sts:AssumeRoleWithWebIdentity")), "federated without condition")
add("IAM-03", "aws.iam.role", role(trust_policy=trust({"AWS": f"arn:aws:iam::{A}:root"})), "same account allowed by baseline",
    overrides={"allowed_trust_principal_types": ["Service", "AWS"]})
add("IAM-03", "aws.iam.role", role(trust_policy=DROP), "trust policy unknown", unknown=["trust_policy"])
# IAM-04
add("IAM-04", "aws.iam.role", role(), "owner tag present")
add("IAM-04", "aws.iam.role", role(tags={}), "owner tag missing")
add("IAM-04", "aws.iam.role", role(tags=DROP), "tags denied", errors=["tags"])
# IAM-05
add("IAM-05", "aws.iam.policy", pol(narrow), "default version readable")
add("IAM-05", "aws.iam.policy", {"aws_managed": False, "default_version_id": "v3"}, "default version document denied", errors=["document"])
add("IAM-05", "aws.iam.policy", pol(narrow, managed=True), "AWS-managed")
add("IAM-05", "aws.iam.policy", pol(narrow), "terraform plan", source="terraform")
# IAM-06 (coverage evaluation; excluded from precision/recall)
add("IAM-06", "aws.iam.role", role(), "inventory complete")
add("IAM-06", "aws.iam.role", role(inline_policies=DROP), "inline inventory denied", errors=["inline_policies"])

def db(**kw):
    d = {"publicly_accessible": False, "storage_encrypted": True, "backup_retention_period": 7, "deletion_protection": True,
         "tags": {"owner": "db", "cspm:visibility": "private", "cspm:criticality": "critical"}}
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d
# RDS
add("RDS-01", "aws.rds.instance", db(), "private database not public")
add("RDS-01", "aws.rds.instance", db(publicly_accessible=True), "private database publicly accessible")
add("RDS-01", "aws.rds.instance", db(publicly_accessible=DROP), "public flag unreadable", errors=["publicly_accessible"])
add("RDS-01", "aws.rds.instance", db(publicly_accessible=True, tags={"owner": "db"}), "undeclared database")
add("RDS-02", "aws.rds.instance", db(), "encrypted storage")
add("RDS-02", "aws.rds.instance", db(storage_encrypted=False), "unencrypted storage")
add("RDS-02", "aws.rds.instance", db(storage_encrypted=DROP), "encryption unknown", unknown=["storage_encrypted"])
add("RDS-03", "aws.rds.instance", db(), "retention meets minimum")
add("RDS-03", "aws.rds.instance", db(backup_retention_period=1), "retention too short")
add("RDS-03", "aws.rds.instance", db(backup_retention_period=0), "backups disabled")
add("RDS-03", "aws.rds.instance", db(backup_retention_period=35), "long retention")
add("RDS-03", "aws.rds.instance", db(backup_retention_period=DROP), "retention computed in plan", source="terraform", unknown=["backup_retention_period"])
add("RDS-04", "aws.rds.instance", db(), "critical with deletion protection")
add("RDS-04", "aws.rds.instance", db(deletion_protection=False), "critical without deletion protection")
add("RDS-04", "aws.rds.instance", db(deletion_protection=False, tags={"owner": "db"}), "not critical")
add("RDS-05", "aws.rds.instance", db(), "owner tag present")
add("RDS-05", "aws.rds.instance", db(tags={"cspm:visibility": "private"}), "owner tag missing")

def trail(**kw):
    d = {"name": "org-trail", "is_logging": True, "is_multi_region_trail": True, "log_file_validation_enabled": True}
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d
add("CT-01", "aws.cloudtrail.trail", trail(), "designated trail logging")
add("CT-01", "aws.cloudtrail.trail", trail(is_logging=False), "designated trail stopped")
add("CT-01", "aws.cloudtrail.trail", trail(is_logging=DROP), "status unreadable", errors=["is_logging"])
add("CT-01", "aws.cloudtrail.trail", trail(name="team-trail", is_logging=False), "not the designated trail")
add("CT-02", "aws.cloudtrail.trail", trail(), "multi-region")
add("CT-02", "aws.cloudtrail.trail", trail(is_multi_region_trail=False), "single region")
add("CT-02", "aws.cloudtrail.trail", trail(name="team-trail", is_multi_region_trail=False), "not designated")
add("CT-03", "aws.cloudtrail.trail", trail(), "validation on")
add("CT-03", "aws.cloudtrail.trail", trail(log_file_validation_enabled=False), "validation off")
add("CT-03", "aws.cloudtrail.trail", trail(log_file_validation_enabled=DROP), "validation unknown", unknown=["log_file_validation_enabled"])

# ---- C1 cases (ADR-0011): labels come from the oracle above, written before the scanner ran
def mk(base, **kw):
    d = dict(base)
    for k, v in kw.items():
        if v is DROP: d.pop(k, None)
        else: d[k] = v
    return d
KEYD = {"key_manager": "CUSTOMER", "key_spec": "SYMMETRIC_DEFAULT", "key_state": "Enabled", "rotation_enabled": True, "policy_public": False}
add("KMS-01", "aws.kms.key", mk(KEYD), "customer key rotated")
add("KMS-01", "aws.kms.key", mk(KEYD, rotation_enabled=False), "customer key not rotated")
add("KMS-01", "aws.kms.key", mk(KEYD, rotation_enabled=DROP), "rotation status denied", errors=["rotation_enabled"])
add("KMS-01", "aws.kms.key", mk(KEYD, key_manager="AWS", rotation_enabled=False), "AWS-managed key")
add("KMS-01", "aws.kms.key", mk(KEYD, key_spec="RSA_2048", rotation_enabled=DROP), "asymmetric key")
add("KMS-01", "aws.kms.key", mk(KEYD, key_state="PendingDeletion", rotation_enabled=False), "key pending deletion")
add("KMS-01", "aws.kms.key", mk(KEYD, key_manager=DROP, rotation_enabled=False), "key metadata unknown", unknown=["key_manager"])
add("KMS-01", "aws.kms.key", mk(KEYD, rotation_enabled=False), "plan: rotation left at the provider default", source="terraform")
add("KMS-02", "aws.kms.key", mk(KEYD), "policy names the account")
add("KMS-02", "aws.kms.key", mk(KEYD, policy_public=True), "policy open to anyone")
add("KMS-02", "aws.kms.key", mk(KEYD, policy_public=DROP), "policy condition not modelled", unknown=["policy_public"])
FND = {"function_name": "fn", "policy_public": False, "url_auth_type": "NO_URL", "tags": {"owner": "app"}}
add("LAMBDA-01", "aws.lambda.function", mk(FND), "no public permission")
add("LAMBDA-01", "aws.lambda.function", mk(FND, policy_public=True), "anyone may invoke")
add("LAMBDA-01", "aws.lambda.function", mk(FND, policy_public=True, tags={"cspm:visibility": "public"}), "declared public")
add("LAMBDA-01", "aws.lambda.function", mk(FND, policy_public=DROP), "plan holds no permission", source="terraform")
add("LAMBDA-02", "aws.lambda.function", mk(FND), "no function URL")
add("LAMBDA-02", "aws.lambda.function", mk(FND, url_auth_type="AWS_IAM"), "URL with IAM auth")
add("LAMBDA-02", "aws.lambda.function", mk(FND, url_auth_type="NONE"), "URL without auth")
add("LAMBDA-02", "aws.lambda.function", mk(FND, url_auth_type="NONE", tags={"cspm:visibility": "public"}), "public webhook declared")
add("LAMBDA-02", "aws.lambda.function", mk(FND, url_auth_type=DROP), "URL config denied", errors=["url_auth_type"])
add("DDB-01", "aws.dynamodb.table", {"table_name": "orders", "point_in_time_recovery": True}, "PITR on")
add("DDB-01", "aws.dynamodb.table", {"table_name": "sessions", "point_in_time_recovery": False}, "PITR off")
add("DDB-01", "aws.dynamodb.table", {"table_name": "x"}, "backups unreadable", errors=["point_in_time_recovery"])
add("DDB-01", "aws.dynamodb.table", {"table_name": "plan", "point_in_time_recovery": False}, "plan: block absent, documented default", source="terraform")
QD = {"queue_name": "q", "policy_public": False, "sse_sqs_enabled": True, "kms_master_key_id": ""}
add("SQS-01", "aws.sqs.queue", mk(QD), "queue policy private")
add("SQS-01", "aws.sqs.queue", mk(QD, policy_public=True), "queue open to anyone")
add("SQS-01", "aws.sqs.queue", mk(QD, policy_public=DROP), "plan holds no queue policy", source="terraform")
add("SQS-02", "aws.sqs.queue", mk(QD), "SSE-SQS")
add("SQS-02", "aws.sqs.queue", mk(QD, sse_sqs_enabled=False, kms_master_key_id="alias/q"), "KMS key")
add("SQS-02", "aws.sqs.queue", mk(QD, sse_sqs_enabled=False), "unencrypted")
add("SQS-02", "aws.sqs.queue", mk(QD, sse_sqs_enabled=DROP), "attribute missing", unknown=["sse_sqs_enabled"])
TD = {"name": "t", "policy_public": False, "kms_master_key_id": "alias/aws/sns"}
add("SNS-01", "aws.sns.topic", mk(TD), "encrypted topic")
add("SNS-01", "aws.sns.topic", mk(TD, kms_master_key_id=""), "unencrypted topic")
add("SNS-01", "aws.sns.topic", mk(TD, kms_master_key_id=DROP), "attributes denied", errors=["kms_master_key_id"])
add("SNS-02", "aws.sns.topic", mk(TD), "default topic policy")
add("SNS-02", "aws.sns.topic", mk(TD, policy_public=True), "anyone may publish")
add("SNS-02", "aws.sns.topic", mk(TD, policy_public=True, tags={"cspm:visibility": "public"}), "declared public topic")
def L(proto, redirect=False, port=80): return {"protocol": proto, "port": port, "redirects_to_https": redirect}
LBD = {"name": "lb", "type": "application", "scheme": "internet-facing", "drop_invalid_header_fields": True, "access_logs_enabled": True,
       "listeners": [L("HTTPS", port=443), L("HTTP", True)]}
add("ELB-01", "aws.elbv2.load_balancer", mk(LBD), "HTTP redirects")
add("ELB-01", "aws.elbv2.load_balancer", mk(LBD, listeners=[L("HTTP")]), "plain HTTP listener")
add("ELB-01", "aws.elbv2.load_balancer", mk(LBD, listeners=[L("HTTPS", port=443)]), "HTTPS only")
add("ELB-01", "aws.elbv2.load_balancer", mk(LBD, type="network", listeners=[L("TCP")]), "network load balancer")
add("ELB-01", "aws.elbv2.load_balancer", mk(LBD, listeners=DROP), "plan holds no listener", source="terraform")
add("ELB-02", "aws.elbv2.load_balancer", mk(LBD), "drops invalid headers")
add("ELB-02", "aws.elbv2.load_balancer", mk(LBD, drop_invalid_header_fields=False), "forwards invalid headers")
add("ELB-02", "aws.elbv2.load_balancer", mk(LBD, type="network", drop_invalid_header_fields=DROP), "NLB has no such attribute")
add("ELB-02", "aws.elbv2.load_balancer", mk(LBD, drop_invalid_header_fields=DROP), "attributes denied", errors=["drop_invalid_header_fields"])
add("ELB-03", "aws.elbv2.load_balancer", mk(LBD), "access logs on")
add("ELB-03", "aws.elbv2.load_balancer", mk(LBD, type="network", access_logs_enabled=False), "NLB without logs")
add("ELB-03", "aws.elbv2.load_balancer", mk(LBD, type="gateway", access_logs_enabled=False), "gateway load balancer")
add("ELB-03", "aws.elbv2.load_balancer", mk(LBD, type=DROP), "type unknown", unknown=["type"])
RD = {"name": "repo", "scan_on_push": True, "image_tag_mutability": "IMMUTABLE", "policy_public": False}
add("ECR-01", "aws.ecr.repository", mk(RD), "scan on push")
add("ECR-01", "aws.ecr.repository", mk(RD, scan_on_push=False), "no scan on push")
add("ECR-01", "aws.ecr.repository", mk(RD, scan_on_push=False), "plan: block absent, documented default", source="terraform")
add("ECR-02", "aws.ecr.repository", mk(RD), "immutable tags")
add("ECR-02", "aws.ecr.repository", mk(RD, image_tag_mutability="IMMUTABLE_WITH_EXCLUSION"), "immutable with exclusions")
add("ECR-02", "aws.ecr.repository", mk(RD, image_tag_mutability="MUTABLE"), "mutable tags")
add("ECR-02", "aws.ecr.repository", mk(RD, image_tag_mutability="MUTABLE_WITH_EXCLUSION"), "mutable with exclusions")
add("ECR-03", "aws.ecr.repository", mk(RD), "no public policy")
add("ECR-03", "aws.ecr.repository", mk(RD, policy_public=True), "anyone may pull")
add("ECR-03", "aws.ecr.repository", mk(RD, policy_public=DROP), "policy condition not modelled", unknown=["policy_public"])
ED = {"name": "c", "endpoint_public_access": True, "public_access_cidrs": ["203.0.113.0/24"], "secrets_encryption": True, "enabled_log_types": ["api", "audit"]}
add("EKS-01", "aws.eks.cluster", mk(ED), "public endpoint restricted")
add("EKS-01", "aws.eks.cluster", mk(ED, public_access_cidrs=["0.0.0.0/0"]), "public endpoint open")
add("EKS-01", "aws.eks.cluster", mk(ED, endpoint_public_access=False, public_access_cidrs=["0.0.0.0/0"]), "private endpoint only")
add("EKS-01", "aws.eks.cluster", mk(ED, public_access_cidrs=["::/0"]), "open over IPv6")
add("EKS-01", "aws.eks.cluster", mk(ED, public_access_cidrs=["0.0.0.0/0"]), "plan: CIDRs left at the documented default", source="terraform")
add("EKS-02", "aws.eks.cluster", mk(ED), "secrets encrypted")
add("EKS-02", "aws.eks.cluster", mk(ED, secrets_encryption=False), "no envelope encryption")
add("EKS-02", "aws.eks.cluster", mk(ED, secrets_encryption=DROP), "describe denied", errors=["secrets_encryption"])
add("EKS-03", "aws.eks.cluster", mk(ED), "audit logs on")
add("EKS-03", "aws.eks.cluster", mk(ED, enabled_log_types=["api"]), "audit logs off")
add("EKS-03", "aws.eks.cluster", mk(ED, enabled_log_types=[]), "no logs")
add("EKS-03", "aws.eks.cluster", mk(ED, enabled_log_types=["api"]), "baseline requires no log type", overrides={"eks_required_log_types": []})
PPD = {"exists": True, "minimum_password_length": 14, "password_reuse_prevention": 24}
add("IAM-07", "aws.iam.password_policy", mk(PPD), "meets baseline")
add("IAM-07", "aws.iam.password_policy", mk(PPD, minimum_password_length=8), "too short")
add("IAM-07", "aws.iam.password_policy", mk(PPD, password_reuse_prevention=5), "reuse allowed")
add("IAM-07", "aws.iam.password_policy", {"exists": False, "minimum_password_length": 0, "password_reuse_prevention": 0}, "no password policy")
add("IAM-07", "aws.iam.password_policy", mk(PPD, password_reuse_prevention=DROP), "plan: reuse prevention computed", source="terraform", unknown=["password_reuse_prevention"])
add("IAM-08", "aws.iam.account_summary", {"root_mfa_enabled": True, "root_access_keys_present": False}, "root MFA on")
add("IAM-08", "aws.iam.account_summary", {"root_mfa_enabled": False, "root_access_keys_present": False}, "root MFA off")
add("IAM-08", "aws.iam.account_summary", {"root_access_keys_present": False}, "summary denied", errors=["root_mfa_enabled"])
add("IAM-09", "aws.iam.account_summary", {"root_mfa_enabled": True, "root_access_keys_present": False}, "no root keys")
add("IAM-09", "aws.iam.account_summary", {"root_mfa_enabled": True, "root_access_keys_present": True}, "root keys present")
def K(status, age): return {"status": status, "age_days": age}
UD = {"user_name": "ana", "console_access": True, "mfa_device_count": 1, "access_keys": [K("Active", 10)]}
add("IAM-10", "aws.iam.user", mk(UD), "console user with MFA")
add("IAM-10", "aws.iam.user", mk(UD, mfa_device_count=0), "console user without MFA")
add("IAM-10", "aws.iam.user", mk(UD, console_access=False, mfa_device_count=0), "programmatic user only")
add("IAM-10", "aws.iam.user", mk(UD, mfa_device_count=DROP), "MFA devices denied", errors=["mfa_device_count"])
add("IAM-11", "aws.iam.user", mk(UD), "fresh key")
add("IAM-11", "aws.iam.user", mk(UD, access_keys=[K("Active", 91)]), "key past 90 days")
add("IAM-11", "aws.iam.user", mk(UD, access_keys=[K("Inactive", 400), K("Active", 90)]), "old key inactive, active at the limit")
add("IAM-11", "aws.iam.user", mk(UD, access_keys=[K("Inactive", 400)]), "only inactive keys")
add("IAM-11", "aws.iam.user", mk(UD, access_keys=[]), "no keys")
add("IAM-11", "aws.iam.user", mk(UD, access_keys=[K("Active", -1)]), "creation date missing")
add("EC2-08", "aws.ec2.account_settings", {"ebs_encryption_by_default": True}, "EBS default encryption on")
add("EC2-08", "aws.ec2.account_settings", {"ebs_encryption_by_default": False}, "EBS default encryption off")
add("EC2-08", "aws.ec2.account_settings", {}, "setting denied", errors=["ebs_encryption_by_default"])
add("GD-01", "aws.guardduty.region_status", {"enabled": True}, "detector enabled")
add("GD-01", "aws.guardduty.region_status", {"enabled": False}, "no detector")
add("GD-01", "aws.guardduty.region_status", {}, "list denied", errors=["enabled"])
add("CFG-01", "aws.config.region_status", {"recording": True, "all_supported": True}, "recording all")
add("CFG-01", "aws.config.region_status", {"recording": False, "all_supported": True}, "recorder stopped")
add("CFG-01", "aws.config.region_status", {"recording": True, "all_supported": False}, "recording a subset")
add("CFG-01", "aws.config.region_status", {"all_supported": True}, "plan holds no recorder status", source="terraform")
add("CF-01", "aws.cloudfront.distribution", {"id": "E1", "viewer_protocol_policies": ["redirect-to-https"]}, "redirects viewers")
add("CF-01", "aws.cloudfront.distribution", {"id": "E2", "viewer_protocol_policies": ["https-only", "allow-all"]}, "one behaviour allows HTTP")
add("CF-01", "aws.cloudfront.distribution", {"id": "E3"}, "behaviours unknown", unknown=["viewer_protocol_policies"])

random.Random(SEED).shuffle(cases)  # case ids were assigned before the shuffle and stay stable
doc = {"version": "eval-set-v3", "frozen": True, "seed": SEED, "baseline": "policies/catalog/baseline.default.json",
       "oracle": "lab/generate/make_eval_set_v3.py (independent Python re-implementation of the rule text)",
       "excluded_from_metrics": sorted(COVERAGE_RULES), "cases": cases}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
data = json.dumps(doc, indent=1, sort_keys=True) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(data)
with open(OUT.replace(".json", ".sha256"), "w", encoding="utf-8", newline="\n") as fh:
    fh.write(hashlib.sha256(data.encode()).hexdigest() + "  eval-set-v3.json\n")
from collections import Counter
print(len(cases), "cases", dict(Counter(c["expected_status"] for c in cases)))
