"""Demo aws-collection fixture (lab level L0): a fictitious account recorded in
the exact shape the live collector emits (allow-listed fields only).

Account 111122223333 is the AWS documentation example account id. No real
resource is described. Run: python lab/generate/make_aws_fixture.py
"""
import json, os, urllib.parse

OUT = os.path.join(os.path.dirname(__file__), "..", "fixtures", "aws", "demo-account.json")
A = "111122223333"
R = "eu-central-1"
AT = "2026-12-01T09:00:00Z"

def key(typ, nid, region=R):
    if typ.startswith("aws.iam."): region = "global"
    return f"aws:{A}:{region}:{typ}:{nid}"

def rec(typ, nid, data, name=None, region=R, errors=None, op="describe"):
    if typ.startswith("aws.iam.") or typ == "aws.s3.account_public_access_block": region = "global"
    r = {"provider": "aws", "scope_id": A, "region": region, "type": typ, "native_id": nid, "name": name or nid,
         "data": data, "collector": ".".join(typ.split(".")[:2]), "operation": op, "observed_at": AT}
    if errors: r["field_errors"] = errors
    return r

def bpa(v): return {k: v for k, v in zip(["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"], v)}
def doc(stmts): return {"Version": "2012-10-17", "Statement": stmts}
def rule(cidr, port, desc): return {"protocol": "tcp", "from_port": port, "to_port": port, "cidr_ipv4": [cidr], "cidr_ipv6": [], "source_security_group_ids": [], "description": desc}

web_arn = f"arn:aws:iam::{A}:role/workload/web-role"
records = [
    rec("aws.s3.account_public_access_block", A, bpa([True, True, False, False]), name="account"),
    # Demo drift: block_public_acls was switched off in the console after the Terraform apply.
    rec("aws.s3.bucket", "cspm-lab-customer-data", {"name": "cspm-lab-customer-data", "arn": "arn:aws:s3:::cspm-lab-customer-data",
        "public_access_block": bpa([False, True, False, False]), "policy_status": {"is_public": False}, "versioning": {"status": "Suspended"},
        "encryption": {"sse_algorithm": "AES256", "source": "aws_default"}, "ownership": {"object_ownership": "BucketOwnerEnforced"},
        "tags": {"owner": "data-team", "cspm:visibility": "private", "cspm:classification": "sensitive", "cspm:criticality": "critical"}}),
    rec("aws.s3.bucket", "cspm-lab-public-assets", {"name": "cspm-lab-public-assets", "arn": "arn:aws:s3:::cspm-lab-public-assets",
        "public_access_block": bpa([False, False, False, False]), "policy_status": {"is_public": True}, "versioning": {"status": "Disabled"},
        "encryption": {"sse_algorithm": "AES256", "source": "aws_default"}, "ownership": {"object_ownership": "ObjectWriter"},
        "tags": {"owner": "web-team", "cspm:visibility": "public"}}),
    rec("aws.s3.bucket", "cspm-lab-exports", {"name": "cspm-lab-exports", "arn": "arn:aws:s3:::cspm-lab-exports",
        "public_access_block": bpa([False, False, False, False]), "policy_status": {"is_public": True}, "versioning": {"status": "Enabled"},
        "encryption": {"sse_algorithm": "aws:kms", "source": "explicit"}, "ownership": {"object_ownership": "BucketOwnerEnforced"},
        "tags": {"owner": "analytics", "cspm:visibility": "private", "cspm:classification": "sensitive"}}),
    rec("aws.ec2.vpc", "vpc-0a1b2c3d", {"vpc_id": "vpc-0a1b2c3d", "is_default": False, "tags": {"owner": "net-team"}}),
    rec("aws.ec2.subnet", "subnet-0pub", {"subnet_id": "subnet-0pub", "links": {"vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d")}, "map_public_ip_on_launch": True, "tags": {}}),
    rec("aws.ec2.subnet", "subnet-0priv", {"subnet_id": "subnet-0priv", "links": {"vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d")}, "map_public_ip_on_launch": False, "tags": {}}),
    rec("aws.ec2.internet_gateway", "igw-0main", {"internet_gateway_id": "igw-0main", "links": {"vpcs": [key("aws.ec2.vpc", "vpc-0a1b2c3d")]}, "tags": {}}),
    rec("aws.ec2.route_table", "rtb-0pub", {"route_table_id": "rtb-0pub", "links": {"vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d"), "subnets": [key("aws.ec2.subnet", "subnet-0pub")]},
        "routes": [{"destination": "0.0.0.0/0", "target_type": "internet_gateway"}, {"destination": "10.20.0.0/16", "target_type": "local"}], "tags": {}}),
    rec("aws.ec2.security_group", "sg-0web", {"group_id": "sg-0web", "group_name": "web", "links": {"vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d")},
        "ingress": [rule("0.0.0.0/0", 443, "https from internet"), rule("0.0.0.0/0", 22, "")], "egress": [rule("0.0.0.0/0", 443, "updates")], "tags": {"owner": "web-team"}}),
    rec("aws.ec2.security_group", "sg-0int", {"group_id": "sg-0int", "group_name": "internal", "links": {"vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d")},
        "ingress": [rule("10.20.0.0/16", 8443, "service mesh")], "egress": [], "tags": {"owner": "net-team"}}),
    rec("aws.ec2.instance", "i-web01", {"instance_id": "i-web01", "state": "running", "network": {"public_ip": True},
        "metadata_options": {"http_tokens": "optional", "http_endpoint": "enabled"},
        "links": {"subnet": key("aws.ec2.subnet", "subnet-0pub"), "vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d"), "security_groups": [key("aws.ec2.security_group", "sg-0web")],
                  "instance_profile": key("aws.iam.instance_profile", "web-profile")}, "tags": {"Name": "web-1", "owner": "web-team"}}, name="web-1"),
    rec("aws.ec2.instance", "i-batch01", {"instance_id": "i-batch01", "state": "running", "network": {"public_ip": False},
        "metadata_options": {"http_tokens": "required", "http_endpoint": "enabled"},
        "links": {"subnet": key("aws.ec2.subnet", "subnet-0priv"), "vpc": key("aws.ec2.vpc", "vpc-0a1b2c3d"), "security_groups": [key("aws.ec2.security_group", "sg-0int"), key("aws.ec2.security_group", "sg-0gone")],
                  "instance_profile": key("aws.iam.instance_profile", "batch-profile")}, "tags": {"Name": "batch-1", "cspm:visibility": "private"}}, name="batch-1"),
    rec("aws.ec2.volume", "vol-0web", {"volume_id": "vol-0web", "encrypted": False, "links": {"instances": [key("aws.ec2.instance", "i-web01")]}, "tags": {}}),
    rec("aws.ec2.volume", "vol-0batch", {"volume_id": "vol-0batch", "encrypted": True, "links": {"instances": [key("aws.ec2.instance", "i-batch01")]}, "tags": {}}),
    rec("aws.iam.role", "web-role", {"role_name": "web-role", "arn": web_arn, "path": "/workload/",
        "trust_policy": doc([{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]),
        "permissions_boundary_arn": "", "attached_policy_arns": [], "links": {"attached_policies": []},
        "inline_policies": [{"name": "read-customer-data", "document": doc([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cspm-lab-customer-data/*"}])}],
        "tags": {}}),
    rec("aws.iam.role", "auditor", {"role_name": "auditor", "arn": f"arn:aws:iam::{A}:role/auditor", "path": "/",
        "trust_policy": doc([{"Effect": "Allow", "Principal": {"AWS": web_arn}, "Action": "sts:AssumeRole"}]),
        "permissions_boundary_arn": "", "attached_policy_arns": ["arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"], "links": {"attached_policies": []},
        "inline_policies": [], "tags": {"owner": "security"}}),
    rec("aws.iam.role", "batch-role", {"role_name": "batch-role", "arn": f"arn:aws:iam::{A}:role/workload/batch-role", "path": "/workload/",
        "trust_policy": doc([{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]),
        "permissions_boundary_arn": f"arn:aws:iam::{A}:policy/workload-boundary", "attached_policy_arns": [f"arn:aws:iam::{A}:policy/ops-admin"],
        "links": {"attached_policies": [key("aws.iam.policy", f"arn:aws:iam::{A}:policy/ops-admin")]},
        "inline_policies": [{"name": "exports", "document": doc([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cspm-lab-exports/*",
                                                                 "Condition": {"IpAddress": {"aws:SourceIp": "10.20.0.0/16"}}}])}],
        "tags": {"owner": "data-team"}}),
    rec("aws.iam.role", "legacy-ci", {"role_name": "legacy-ci", "arn": f"arn:aws:iam::{A}:role/legacy-ci", "path": "/",
        "trust_policy": doc([{"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com"}, "Action": "sts:AssumeRoleWithWebIdentity",
                              "Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": "repo:lab-org/*"}}}]),
        "permissions_boundary_arn": "", "attached_policy_arns": [], "links": {"attached_policies": []}, "tags": {"owner": "platform"}},
        errors={"inline_policies": "AccessDenied"}),
    rec("aws.iam.policy", f"arn:aws:iam::{A}:policy/ops-admin", {"policy_name": "ops-admin", "arn": f"arn:aws:iam::{A}:policy/ops-admin", "aws_managed": False,
        "default_version_id": "v1", "document": doc([{"Effect": "Allow", "Action": "*", "Resource": "*"}])}, name="ops-admin"),
    rec("aws.iam.instance_profile", "web-profile", {"name": "web-profile", "arn": f"arn:aws:iam::{A}:instance-profile/web-profile", "links": {"roles": [key("aws.iam.role", "web-role")]}}),
    rec("aws.iam.instance_profile", "batch-profile", {"name": "batch-profile", "arn": f"arn:aws:iam::{A}:instance-profile/batch-profile", "links": {"roles": [key("aws.iam.role", "batch-role")]}}),
    rec("aws.rds.instance", "orders-db", {"identifier": "orders-db", "arn": f"arn:aws:rds:{R}:{A}:db:orders-db", "engine": "postgres", "publicly_accessible": False,
        "storage_encrypted": True, "backup_retention_period": 1, "deletion_protection": False, "links": {"security_groups": [key("aws.ec2.security_group", "sg-0int")]},
        "tags": {"owner": "data-team", "cspm:criticality": "critical", "cspm:classification": "sensitive", "cspm:visibility": "private"}}),
    rec("aws.cloudtrail.trail", "org-trail", {"name": "org-trail", "arn": f"arn:aws:cloudtrail:{R}:{A}:trail/org-trail", "is_logging": True,
        "is_multi_region_trail": False, "log_file_validation_enabled": True, "home_region": R}),
]
records[-1]["unknown"] = ["tags"]
coverage = [
    {"collector": "aws.s3", "region": "global", "status": "COMPLETE", "pages": 1, "count": 3, "required": True},
    {"collector": "aws.s3", "region": R, "status": "COMPLETE", "pages": 1, "count": 3, "required": True},
    {"collector": "aws.ec2", "region": R, "status": "COMPLETE", "pages": 8, "count": 11, "required": True},
    {"collector": "aws.iam", "region": "global", "status": "PARTIAL", "pages": 3, "count": 7, "error_code": "AccessDenied",
     "detail": "iam:ListRolePolicies denied for one role", "required": True},
    {"collector": "aws.rds", "region": R, "status": "COMPLETE", "pages": 1, "count": 1},
    {"collector": "aws.cloudtrail", "region": R, "status": "COMPLETE", "pages": 1, "count": 1},
]
doc_out = {"schema_version": "1", "kind": "aws-collection", "label": "DEMO fixture (fictitious account, not live data)",
           "account_id": A, "regions": [R], "recorded_at": AT, "records": records, "coverage": coverage}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(doc_out, fh, indent=1); fh.write("\n")
print(len(records), "records")
