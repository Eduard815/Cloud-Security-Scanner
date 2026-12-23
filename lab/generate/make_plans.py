"""Deterministic generator of synthetic Terraform plan fixtures (lab level L1).

The output has the shape of `terraform show -json` (format_version 1.2) for the
HCL in lab/terraform/offline-only/golden-web. With Terraform installed you can
produce the real plan from that HCL; this generator exists so the lab works
without Terraform or cloud credentials. Labels live in lab/expected and were
written from the scenario description, not from scanner output.

Run: python lab/generate/make_plans.py
"""
import copy, json, os

ROOT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "terraform")
AWS = "registry.terraform.io/hashicorp/aws"
ACCT = "111122223333"
CANARY = "CSPM-CANARY-7f3a9c"  # must never appear in any scanner output

def res(addr, typ, name, values, actions=("no-op",), unknown=None, sensitive=None, index=None, mode="managed"):
    return {"address": addr, "mode": mode, "type": typ, "name": name, "index": index, "values": values,
            "actions": list(actions), "unknown": unknown or {}, "sensitive": sensitive or {}}

def cfg(addr, typ, name, expressions):
    return {"address": addr, "mode": "managed", "type": typ, "name": name, "provider_config_key": "aws",
            "expressions": expressions, "schema_version": 0}

def ref(*refs): return {"references": list(refs)}
def const(v): return {"constant_value": v}

def policy(stmts): return json.dumps({"Version": "2012-10-17", "Statement": stmts}, separators=(",", ":"))

def plan(root, children, config_root, module_calls, deleted=()):
    def pv(r):
        d = {"address": r["address"], "mode": r["mode"], "type": r["type"], "name": r["name"],
             "provider_name": AWS, "schema_version": 0, "values": r["values"], "sensitive_values": r["sensitive"]}
        if r["index"] is not None: d["index"] = r["index"]
        return d
    def rc(r, module=None):
        d = {"address": r["address"], "mode": r["mode"], "type": r["type"], "name": r["name"], "provider_name": AWS,
             "change": {"actions": r["actions"], "before": None if "create" in r["actions"] and len(r["actions"]) == 1 else {},
                        "after": r["values"], "after_unknown": r["unknown"], "before_sensitive": False, "after_sensitive": r["sensitive"]}}
        if module: d["module_address"] = module
        if r["index"] is not None: d["index"] = r["index"]
        return d
    changes = [rc(r) for r in root if r["mode"] == "managed"]
    for maddr, rs in children:
        changes += [rc(r, maddr) for r in rs]
    for addr, typ, name in deleted:
        changes.append({"address": addr, "mode": "managed", "type": typ, "name": name, "provider_name": AWS,
                        "change": {"actions": ["delete"], "before": {}, "after": None, "after_unknown": {}, "before_sensitive": {}, "after_sensitive": False}})
    return {
        "format_version": "1.2", "terraform_version": "1.17.3",
        "planned_values": {"root_module": {"resources": [pv(r) for r in root],
                                           "child_modules": [{"address": m, "resources": [pv(r) for r in rs]} for m, rs in children]}},
        "resource_changes": changes,
        "configuration": {"provider_config": {"aws": {"name": "aws", "full_name": AWS, "expressions": {"region": const("eu-central-1")}}},
                          "root_module": {"resources": config_root, "module_calls": module_calls}},
        "timestamp": "2026-12-01T10:00:00Z",
    }

def golden():
    trust_ec2 = policy([{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}])
    web_role_arn = f"arn:aws:iam::{ACCT}:role/workload/web-role"
    root = [
        res("aws_s3_bucket.customer_data", "aws_s3_bucket", "customer_data", {
            "bucket": "cspm-lab-customer-data", "id": "cspm-lab-customer-data", "arn": "arn:aws:s3:::cspm-lab-customer-data",
            "force_destroy": False, "tags": {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive", "cspm:criticality": "critical"},
            "tags_all": {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive", "cspm:criticality": "critical"},
            "versioning": [{"enabled": False, "mfa_delete": False}],
            "server_side_encryption_configuration": [{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256", "kms_master_key_id": ""}], "bucket_key_enabled": False}]}]}),
        res("aws_s3_bucket_public_access_block.customer_data", "aws_s3_bucket_public_access_block", "customer_data", {
            "bucket": "cspm-lab-customer-data", "block_public_acls": True, "ignore_public_acls": True,
            "block_public_policy": False, "restrict_public_buckets": False}, actions=("update",)),
        res("aws_s3_bucket_versioning.customer_data", "aws_s3_bucket_versioning", "customer_data", {
            "bucket": "cspm-lab-customer-data", "versioning_configuration": [{"status": "Suspended", "mfa_delete": ""}]}),
        res("aws_s3_bucket_ownership_controls.customer_data", "aws_s3_bucket_ownership_controls", "customer_data", {
            "bucket": "cspm-lab-customer-data", "rule": [{"object_ownership": "BucketOwnerEnforced"}]}),
        res("aws_s3_bucket.public_assets", "aws_s3_bucket", "public_assets", {
            "bucket": "cspm-lab-public-assets", "force_destroy": False, "tags": {"owner": "web-team", "cspm:visibility": "public"},
            "tags_all": {"owner": "web-team", "cspm:visibility": "public"}},
            actions=("create",), unknown={"arn": True, "id": True, "versioning": True, "server_side_encryption_configuration": True}),
        res("aws_s3_bucket_policy.public_assets", "aws_s3_bucket_policy", "public_assets", {
            "policy": policy([{"Sid": "PublicRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cspm-lab-public-assets/*"}])},
            actions=("create",), unknown={"bucket": True, "id": True}),
        res("aws_s3_bucket.logs", "aws_s3_bucket", "logs", {"bucket_prefix": "cspm-lab-logs-", "force_destroy": False, "tags": None, "tags_all": {}},
            actions=("create",), unknown={"bucket": True, "arn": True, "id": True, "versioning": True, "server_side_encryption_configuration": True}),
        res("aws_s3_account_public_access_block.this", "aws_s3_account_public_access_block", "this", {
            "account_id": ACCT, "block_public_acls": True, "ignore_public_acls": True, "block_public_policy": True, "restrict_public_buckets": True}),
        res("aws_vpc.main", "aws_vpc", "main", {"id": "vpc-0a1b2c3d", "cidr_block": "10.20.0.0/16", "tags": {"owner": "net-team"}, "tags_all": {"owner": "net-team"}}),
        res("aws_subnet.public", "aws_subnet", "public", {"id": "subnet-0pub", "vpc_id": "vpc-0a1b2c3d", "cidr_block": "10.20.1.0/24", "map_public_ip_on_launch": True, "tags": None, "tags_all": {}}),
        res("aws_security_group.web", "aws_security_group", "web", {
            "id": "sg-0web", "name": "web", "description": "web tier", "vpc_id": "vpc-0a1b2c3d", "tags": {"owner": "web-team"}, "tags_all": {"owner": "web-team"},
            "ingress": [
                {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [], "description": "https from internet", "security_groups": [], "self": False, "prefix_list_ids": []},
                {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [], "description": "", "security_groups": [], "self": False, "prefix_list_ids": []}],
            "egress": [{"from_port": 0, "to_port": 0, "protocol": "-1", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [], "description": "all outbound", "security_groups": [], "self": False, "prefix_list_ids": []}]}),
        res("aws_security_group.internal", "aws_security_group", "internal", {
            "id": "sg-0int", "name": "internal", "description": "internal", "vpc_id": "vpc-0a1b2c3d", "tags": {"owner": "net-team"}, "tags_all": {"owner": "net-team"}},
            unknown={"ingress": True, "egress": True}),
        res("aws_vpc_security_group_ingress_rule.internal_https", "aws_vpc_security_group_ingress_rule", "internal_https", {
            "security_group_id": "sg-0int", "cidr_ipv4": "10.20.0.0/16", "cidr_ipv6": None, "from_port": 443, "to_port": 443, "ip_protocol": "tcp",
            "description": "https from vpc", "referenced_security_group_id": None}),
    ]
    for i in (0, 1):
        root.append(res(f"aws_instance.web[{i}]", "aws_instance", "web", {
            "id": f"i-web0{i+1}", "ami": "ami-0123456789abcdef0", "instance_type": "t3.micro", "associate_public_ip_address": True,
            "subnet_id": "subnet-0pub", "vpc_security_group_ids": ["sg-0web"], "iam_instance_profile": "web-profile",
            "user_data": f"#!/bin/sh\nexport DB_PASSWORD={CANARY}\n",
            "metadata_options": [{"http_endpoint": "enabled", "http_tokens": "optional" if i == 0 else "required", "http_put_response_hop_limit": 1, "instance_metadata_tags": "disabled"}],
            "root_block_device": [{"encrypted": i == 1, "volume_size": 8, "volume_type": "gp3", "delete_on_termination": True}],
            "ebs_block_device": [], "tags": {"Name": f"web-{i+1}", "owner": "web-team"}, "tags_all": {"Name": f"web-{i+1}", "owner": "web-team"}},
            index=i, actions=("update",)))
    root += [
        res("aws_ebs_volume.data", "aws_ebs_volume", "data", {"availability_zone": "eu-central-1a", "size": 20, "encrypted": True, "tags": {"owner": "web-team"}, "tags_all": {"owner": "web-team"}},
            actions=("create",), unknown={"id": True, "arn": True, "kms_key_id": True}),
        res("aws_iam_role.web", "aws_iam_role", "web", {
            "name": "web-role", "path": "/workload/", "arn": web_role_arn, "assume_role_policy": trust_ec2,
            "permissions_boundary": None, "tags": None, "tags_all": {}, "inline_policy": [], "managed_policy_arns": []}),
        res("aws_iam_role_policy.web_read", "aws_iam_role_policy", "web_read", {
            "name": "read-customer-data", "role": "web-role",
            "policy": policy([{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::cspm-lab-customer-data/*"}])}),
        res("aws_iam_instance_profile.web", "aws_iam_instance_profile", "web", {"name": "web-profile", "role": "web-role", "arn": f"arn:aws:iam::{ACCT}:instance-profile/web-profile"}),
        res("aws_iam_role.auditor", "aws_iam_role", "auditor", {
            "name": "auditor", "path": "/", "arn": f"arn:aws:iam::{ACCT}:role/auditor",
            "assume_role_policy": policy([{"Effect": "Allow", "Principal": {"AWS": web_role_arn}, "Action": "sts:AssumeRole"}]),
            "permissions_boundary": None, "tags": {"owner": "security"}, "tags_all": {"owner": "security"}, "inline_policy": [], "managed_policy_arns": []}),
        res("aws_iam_role_policy_attachment.auditor_s3", "aws_iam_role_policy_attachment", "auditor_s3", {
            "role": "auditor", "policy_arn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}),
        res("aws_iam_role.ops", "aws_iam_role", "ops", {
            "name": "ops", "path": "/", "arn": f"arn:aws:iam::{ACCT}:role/ops",
            "assume_role_policy": policy([{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "sts:AssumeRole"}]),
            "permissions_boundary": None, "tags": {"owner": "ops"}, "tags_all": {"owner": "ops"}, "inline_policy": [], "managed_policy_arns": []}),
        res("aws_iam_policy.admin", "aws_iam_policy", "admin", {
            "name": "ops-admin", "path": "/", "policy": policy([{"Effect": "Allow", "Action": "*", "Resource": "*"}])},
            actions=("create",), unknown={"arn": True, "id": True, "policy_id": True}),
        res("aws_iam_role_policy_attachment.ops_admin", "aws_iam_role_policy_attachment", "ops_admin", {"role": "ops"},
            actions=("create",), unknown={"policy_arn": True, "id": True}),
        res("aws_cloudtrail.org", "aws_cloudtrail", "org", {
            "name": "org-trail", "s3_bucket_name": "cspm-lab-trail", "enable_logging": True, "is_multi_region_trail": False,
            "enable_log_file_validation": True, "include_global_service_events": True, "tags": {"owner": "security"}, "tags_all": {"owner": "security"}},
            actions=("create",), unknown={"arn": True, "id": True, "home_region": True}),
        res("aws_lambda_function.thumbnailer", "aws_lambda_function", "thumbnailer", {"function_name": "thumbnailer", "runtime": "python3.12"},
            actions=("create",), unknown={"arn": True}),
        res("data.aws_caller_identity.current", "aws_caller_identity", "current", {"account_id": ACCT}, mode="data"),
    ]
    db = [
        res("module.database.aws_db_instance.orders", "aws_db_instance", "orders", {
            "identifier": "orders-db", "engine": "postgres", "publicly_accessible": False, "storage_encrypted": True,
            "backup_retention_period": 1, "deletion_protection": False, "password": CANARY, "vpc_security_group_ids": ["sg-0db"],
            "tags": {"owner": "data-team", "cspm:criticality": "critical", "cspm:classification": "sensitive", "cspm:visibility": "private"},
            "tags_all": {"owner": "data-team", "cspm:criticality": "critical", "cspm:classification": "sensitive", "cspm:visibility": "private"}},
            actions=("delete", "create"), unknown={"arn": True, "id": True, "endpoint": True}, sensitive={"password": True}),
        res("module.database.aws_security_group.db", "aws_security_group", "db", {
            "id": "sg-0db", "name": "db", "description": "db", "vpc_id": "vpc-0a1b2c3d", "tags": {"owner": "data-team"}, "tags_all": {"owner": "data-team"},
            "ingress": [{"from_port": 5432, "to_port": 5432, "protocol": "tcp", "cidr_blocks": ["10.20.0.0/16"], "ipv6_cidr_blocks": [], "description": "postgres from vpc", "security_groups": [], "self": False, "prefix_list_ids": []}],
            "egress": []}),
    ]
    config_root = [
        cfg("aws_s3_bucket.customer_data", "aws_s3_bucket", "customer_data", {"bucket": const("cspm-lab-customer-data"), "tags": const({})}),
        cfg("aws_s3_bucket_public_access_block.customer_data", "aws_s3_bucket_public_access_block", "customer_data", {"bucket": ref("aws_s3_bucket.customer_data.id", "aws_s3_bucket.customer_data"), "block_public_acls": const(True)}),
        cfg("aws_s3_bucket_versioning.customer_data", "aws_s3_bucket_versioning", "customer_data", {"bucket": ref("aws_s3_bucket.customer_data.id", "aws_s3_bucket.customer_data"), "versioning_configuration": [{"status": const("Suspended")}]}),
        cfg("aws_s3_bucket_ownership_controls.customer_data", "aws_s3_bucket_ownership_controls", "customer_data", {"bucket": ref("aws_s3_bucket.customer_data.id", "aws_s3_bucket.customer_data"), "rule": [{"object_ownership": const("BucketOwnerEnforced")}]}),
        cfg("aws_s3_bucket.public_assets", "aws_s3_bucket", "public_assets", {"bucket": const("cspm-lab-public-assets")}),
        cfg("aws_s3_bucket_policy.public_assets", "aws_s3_bucket_policy", "public_assets", {"bucket": ref("aws_s3_bucket.public_assets.id", "aws_s3_bucket.public_assets"), "policy": const("...")}),
        cfg("aws_s3_bucket.logs", "aws_s3_bucket", "logs", {"bucket_prefix": const("cspm-lab-logs-")}),
        cfg("aws_s3_account_public_access_block.this", "aws_s3_account_public_access_block", "this", {"block_public_acls": const(True)}),
        cfg("aws_vpc.main", "aws_vpc", "main", {"cidr_block": const("10.20.0.0/16")}),
        cfg("aws_subnet.public", "aws_subnet", "public", {"vpc_id": ref("aws_vpc.main.id", "aws_vpc.main")}),
        cfg("aws_security_group.web", "aws_security_group", "web", {"vpc_id": ref("aws_vpc.main.id", "aws_vpc.main"), "ingress": const([]), "egress": const([])}),
        cfg("aws_security_group.internal", "aws_security_group", "internal", {"vpc_id": ref("aws_vpc.main.id", "aws_vpc.main")}),
        cfg("aws_vpc_security_group_ingress_rule.internal_https", "aws_vpc_security_group_ingress_rule", "internal_https", {"security_group_id": ref("aws_security_group.internal.id", "aws_security_group.internal")}),
        cfg("aws_instance.web", "aws_instance", "web", {
            "subnet_id": ref("aws_subnet.public.id", "aws_subnet.public"),
            "vpc_security_group_ids": ref("aws_security_group.web.id", "aws_security_group.web"),
            "iam_instance_profile": ref("aws_iam_instance_profile.web.name", "aws_iam_instance_profile.web"),
            "metadata_options": [{"http_tokens": ref("var.http_tokens")}], "root_block_device": [{"encrypted": const(False)}], "user_data": ref("local.user_data")}),
        cfg("aws_ebs_volume.data", "aws_ebs_volume", "data", {"encrypted": const(True)}),
        cfg("aws_iam_role.web", "aws_iam_role", "web", {"name": const("web-role"), "path": const("/workload/"), "assume_role_policy": ref("data.aws_iam_policy_document.ec2_trust.json")}),
        cfg("aws_iam_role_policy.web_read", "aws_iam_role_policy", "web_read", {"role": ref("aws_iam_role.web.id", "aws_iam_role.web"), "policy": const("...")}),
        cfg("aws_iam_instance_profile.web", "aws_iam_instance_profile", "web", {"role": ref("aws_iam_role.web.name", "aws_iam_role.web")}),
        cfg("aws_iam_role.auditor", "aws_iam_role", "auditor", {"name": const("auditor")}),
        cfg("aws_iam_role_policy_attachment.auditor_s3", "aws_iam_role_policy_attachment", "auditor_s3", {"role": ref("aws_iam_role.auditor.name", "aws_iam_role.auditor"), "policy_arn": const("arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess")}),
        cfg("aws_iam_role.ops", "aws_iam_role", "ops", {"name": const("ops")}),
        cfg("aws_iam_policy.admin", "aws_iam_policy", "admin", {"name": const("ops-admin")}),
        cfg("aws_iam_role_policy_attachment.ops_admin", "aws_iam_role_policy_attachment", "ops_admin", {"role": ref("aws_iam_role.ops.name", "aws_iam_role.ops"), "policy_arn": ref("aws_iam_policy.admin.arn", "aws_iam_policy.admin")}),
        cfg("aws_cloudtrail.org", "aws_cloudtrail", "org", {"name": const("org-trail")}),
        cfg("aws_lambda_function.thumbnailer", "aws_lambda_function", "thumbnailer", {}),
    ]
    module_calls = {"database": {"source": "./modules/database", "module": {"resources": [
        cfg("aws_db_instance.orders", "aws_db_instance", "orders", {"vpc_security_group_ids": ref("aws_security_group.db.id", "aws_security_group.db"), "password": ref("var.db_password")}),
        cfg("aws_security_group.db", "aws_security_group", "db", {"ingress": const([]), "egress": const([])}),
    ]}}}
    return plan(root, [("module.database", db)], config_root, module_calls, deleted=[("aws_s3_bucket.old_backups", "aws_s3_bucket", "old_backups")])

def write(name, doc):
    os.makedirs(ROOT, exist_ok=True)
    with open(os.path.join(ROOT, name), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")

def main():
    g = golden()
    write("golden-web.plan.json", g)
    # Remediated variant: what a fresh plan of the patched HCL looks like (S3-01 and S3-04 fixed).
    fixed = copy.deepcopy(g)
    for r in fixed["planned_values"]["root_module"]["resources"]:
        if r["address"] == "aws_s3_bucket_public_access_block.customer_data":
            r["values"].update({"block_public_policy": True, "restrict_public_buckets": True})
        if r["address"] == "aws_s3_bucket_versioning.customer_data":
            r["values"]["versioning_configuration"][0]["status"] = "Enabled"
    write("golden-web-remediated.plan.json", fixed)
    # Unsupported major format version.
    bad = copy.deepcopy(g); bad["format_version"] = "2.0"
    write("invalid-format-version.plan.json", bad)
    # Deep nesting bomb (rejected by the depth limit before full decode).
    deep = {"format_version": "1.2", "planned_values": {"root_module": {"resources": []}}, "x": None}
    cur = deep
    for _ in range(200):
        cur["x"] = {"x": None}; cur = cur["x"]
    write("hostile-deep.plan.json", deep)

if __name__ == "__main__":
    main()
