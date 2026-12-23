"""Labelled baseline/live pairs for drift acceptance (SPEC §11: at least 12).

Labels follow the drift definition: drift needs a confirmed baseline and an
explicit mapping; otherwise INTENT_VS_LIVE / UNMAPPED / AMBIGUOUS. Written by
hand from the case description, before running the engine.

Run: python lab/generate/make_drift_pairs.py
"""
import json, os

OUT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "drift", "pairs.json")
ACCT = "111122223333"
WS = "lab/drift"
REGION = "eu-central-1"
CONFIRMED = {"commit": "4f9d2c1a7b", "workspace": WS, "applied_at": "2026-11-30T12:00:00Z", "account_id": ACCT}
COMPLETE = [{"collector": c, "region": r, "status": "COMPLETE", "pages": 1, "count": 1, "required": True}
            for c, r in [("aws.s3", "global"), ("aws.s3", REGION), ("aws.rds", REGION), ("aws.iam", "global"), ("aws.ec2", REGION)]]

def bucket_data(name, versioning="Enabled", bpa=True, enc="AES256", tags=None):
    d = {"name": name, "versioning": {"status": versioning}, "encryption": {"sse_algorithm": enc, "source": "explicit" if enc != "AES256" else "aws_default"},
         "ownership": {"object_ownership": "BucketOwnerEnforced"}, "tags": tags if tags is not None else {"owner": "data"}}
    if bpa is not None:
        d["public_access_block"] = {k: bpa for k in ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]}
    return d

def tf(addr, typ, data, unknown=(), replace=False, region=REGION):
    return {"provider": "terraform", "scope_id": WS, "region": region, "type": typ, "native_id": addr, "name": addr,
            "resource_key": f"terraform:{WS}:{addr}", "data": data, "unknown": list(unknown), "collector": "terraform",
            "operation": "plan", "observed_at": "2026-12-01T00:00:00Z",
            "terraform": {"address": addr, "mode": "managed", "provider_name": "aws", "source_type": typ, "actions": ["delete", "create"] if replace else ["no-op"], "replace": replace}}

def live(nid, typ, data, region=REGION, errors=None):
    r = {"provider": "aws", "scope_id": ACCT, "region": region, "type": typ, "native_id": nid, "name": nid, "data": data,
         "collector": typ.rsplit(".", 1)[0], "operation": "describe", "observed_at": "2026-12-02T00:00:00Z"}
    if errors: r["field_errors"] = errors
    return r

def lkey(typ, nid, region=REGION):
    if typ == "aws.iam.role": region = "global"
    return f"aws:{ACCT}:{region}:{typ}:{nid}"

def rds(ident, public=False, enc=True, dp=True, br=7):
    return {"identifier": ident, "publicly_accessible": public, "storage_encrypted": enc, "deletion_protection": dp, "backup_retention_period": br, "tags": {"owner": "db"}}

pairs = []
def pair(cid, desc, baseline, observed, expected, mode="DRIFT", confirmation=CONFIRMED, coverage=COMPLETE, operator=None):
    pairs.append({"case_id": cid, "description": desc, "confirmation": confirmation, "baseline": baseline, "observed": observed,
                  "coverage": coverage, "operator_mappings": operator or [], "expected_mode": mode, "expected": expected})

B = "aws_s3_bucket.data"
pair("drift-01", "Identical security configuration: every field MATCH.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data"))],
     [{"tf_address": B, "field_path": "versioning.status", "state": "MATCH"}, {"tf_address": B, "field_path": "public_access_block.block_public_policy", "state": "MATCH"}])
pair("drift-02", "Versioning suspended in the console after apply: DIFFERENT on a security field.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data", versioning="Suspended"))],
     [{"tf_address": B, "field_path": "versioning.status", "state": "DIFFERENT"}, {"tf_address": B, "field_path": "encryption.sse_algorithm", "state": "MATCH"}])
pair("drift-03", "Same attached policies listed in a different order: MATCH (set comparator).",
     [tf("aws_iam_role.app", "aws.iam.role", {"role_name": "app", "permissions_boundary_arn": "", "attached_policy_arns": ["arn:aws:iam::aws:policy/B", "arn:aws:iam::aws:policy/A"]})],
     [live("app", "aws.iam.role", {"role_name": "app", "permissions_boundary_arn": "", "attached_policy_arns": ["arn:aws:iam::aws:policy/A", "arn:aws:iam::aws:policy/B"]})],
     [{"tf_address": "aws_iam_role.app", "field_path": "attached_policy_arns", "state": "MATCH"}])
pair("drift-04", "Implicit AWS default encryption in the plan vs explicit AES256 observed: MATCH.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data", enc="AES256"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data", enc="AES256"))],
     [{"tf_address": B, "field_path": "encryption.sse_algorithm", "state": "MATCH"}])
pair("drift-05", "Bucket renamed in code (new name not yet applied): planned resource MISSING_CONFIRMED, old live bucket UNMANAGED_CANDIDATE.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data-v2"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data"))],
     [{"tf_address": B, "state": "MISSING_CONFIRMED"}, {"live_key": lkey("aws.s3.bucket", "lab-data"), "state": "UNMANAGED_CANDIDATE"}])
pair("drift-06", "Planned replacement of an RDS instance; live is public: DIFFERENT and flagged replace.",
     [tf("aws_db_instance.orders", "aws.rds.instance", rds("orders"), replace=True)], [live("orders", "aws.rds.instance", rds("orders", public=True))],
     [{"tf_address": "aws_db_instance.orders", "field_path": "publicly_accessible", "state": "DIFFERENT", "replace": True}])
pair("drift-07", "Partial import: S3 inventory incomplete, so a missing bucket is UNMAPPED, never MISSING_CONFIRMED, and nothing is UNMANAGED.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("other", "aws.s3.bucket", bucket_data("other"))],
     [{"tf_address": B, "state": "UNMAPPED"}],
     coverage=[{"collector": "aws.s3", "region": "global", "status": "PARTIAL", "error_code": "AccessDenied"}, {"collector": "aws.s3", "region": REGION, "status": "PARTIAL"}])
pair("drift-08", "Same RDS identifier but in another region: no mapping across regions.",
     [tf("aws_db_instance.orders", "aws.rds.instance", rds("orders"))], [live("orders", "aws.rds.instance", rds("orders"), region="eu-west-1")],
     [{"tf_address": "aws_db_instance.orders", "state": "MISSING_CONFIRMED"}])
pair("drift-09", "Baseline never confirmed as applied: results are INTENT_VS_LIVE even where values differ.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data", versioning="Suspended"))],
     [{"tf_address": B, "field_path": "versioning.status", "state": "DIFFERENT"}], mode="INTENT_VS_LIVE", confirmation=None)
pair("drift-10", "Two planned resources claim the same live bucket: AMBIGUOUS for both.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data")), tf("module.copy.aws_s3_bucket.data", "aws.s3.bucket", bucket_data("lab-data"))],
     [live("lab-data", "aws.s3.bucket", bucket_data("lab-data"))],
     [{"tf_address": B, "state": "AMBIGUOUS"}, {"tf_address": "module.copy.aws_s3_bucket.data", "state": "AMBIGUOUS"}])
pair("drift-11", "Block Public Access not managed by the plan: the four BPA fields are UNKNOWN, not MATCH.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data", bpa=None), unknown=["public_access_block"])], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data", bpa=False))],
     [{"tf_address": B, "field_path": "public_access_block.block_public_acls", "state": "UNKNOWN"}, {"tf_address": B, "field_path": "versioning.status", "state": "MATCH"}])
pair("drift-12", "Live field unreadable (AccessDenied): UNKNOWN, no drift concluded.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))],
     [live("lab-data", "aws.s3.bucket", {k: v for k, v in bucket_data("lab-data").items() if k != "versioning"}, errors={"versioning.status": "AccessDenied"})],
     [{"tf_address": B, "field_path": "versioning.status", "state": "UNKNOWN"}])
pair("drift-13", "Bucket name unknown in the plan (bucket_prefix); the operator selected the live bucket: compared, verified_by operator.",
     [tf("aws_s3_bucket.logs", "aws.s3.bucket", {k: v for k, v in bucket_data("x").items() if k != "name"}, unknown=["name"])],
     [live("lab-logs-123", "aws.s3.bucket", bucket_data("lab-logs-123"))],
     [{"tf_address": "aws_s3_bucket.logs", "field_path": "versioning.status", "state": "MATCH", "verified_by": "operator"}],
     operator=[{"tf_address": "aws_s3_bucket.logs", "live_key": lkey("aws.s3.bucket", "lab-logs-123"), "verified_by": "operator"}])
pair("drift-14", "Operator maps a bucket to an RDS instance: incompatible types are refused (UNMAPPED).",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("orders", "aws.rds.instance", rds("orders"))],
     [{"tf_address": B, "state": "UNMAPPED", "reason": "INCOMPATIBLE_TYPES"}],
     operator=[{"tf_address": B, "live_key": lkey("aws.rds.instance", "orders"), "verified_by": "operator"}])
pair("drift-15", "Confirmation for another account: never DRIFT.",
     [tf(B, "aws.s3.bucket", bucket_data("lab-data"))], [live("lab-data", "aws.s3.bucket", bucket_data("lab-data"))],
     [{"tf_address": B, "field_path": "versioning.status", "state": "MATCH"}], mode="INTENT_VS_LIVE",
     confirmation=dict(CONFIRMED, account_id="999988887777"))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    json.dump({"account_id": ACCT, "region": REGION, "pairs": pairs}, fh, indent=1); fh.write("\n")
print(len(pairs), "drift pairs")
