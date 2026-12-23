"""Writes the four contract fixtures (fail, pass, unknown, not_applicable) per rule.

Labels are written from the rule text in SPEC Annex A1, not from the Rego code.
Run: python policies/tests/make_fixtures.py   (output is committed; CI checks it is current)
"""
import json, os

K = "KNOWN"
OUT = os.path.join(os.path.dirname(__file__), "fixtures")
BPA = ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]

def inp(typ, attrs=None, states=None, ctx=None, source="aws"):
    c = {"source": source}
    c.update(ctx or {})
    return {"schema_version": "1", "resource": {"type": typ, "key": "fixture:" + typ, "attributes": attrs or {}},
            "context": c, "field_states": states or {}}

def known(*paths): return {p: K for p in paths}

def case(name, expect, i, engine_level=False):
    c = {"name": name, "expect": expect, "input": i}
    if engine_level: c["engine_level"] = True
    return c

def other(typ="aws.ec2.vpc"):
    return case("not_applicable", "NOT_APPLICABLE", inp(typ), engine_level=True)

F = {}
pab_states = known(*["public_access_block." + f for f in BPA])
F["S3-01"] = ("cspm.aws.s3.s3_01", [
    case("fail", "FAIL", inp("aws.s3.bucket", {"public_access_block": {"block_public_acls": True, "ignore_public_acls": True, "block_public_policy": False, "restrict_public_buckets": True}}, pab_states, {"declared_private": True})),
    case("pass", "PASS", inp("aws.s3.bucket", {"public_access_block": {f: True for f in BPA}}, pab_states, {"declared_private": True})),
    case("unknown", "UNKNOWN", inp("aws.s3.bucket", {}, {}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.s3.bucket", {"public_access_block": {f: False for f in BPA}}, pab_states, {"declared_private": False})),
])
acct_states = known(*BPA)
F["S3-02"] = ("cspm.aws.s3.s3_02", [
    case("fail", "FAIL", inp("aws.s3.account_public_access_block", {f: f != "ignore_public_acls" for f in BPA}, acct_states, {"account_bpa_required": True})),
    case("pass", "PASS", inp("aws.s3.account_public_access_block", {f: True for f in BPA}, acct_states, {"account_bpa_required": True})),
    case("unknown", "UNKNOWN", inp("aws.s3.account_public_access_block", {"block_public_acls": True}, {"block_public_acls": K, "ignore_public_acls": "ERROR"}, {"account_bpa_required": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.s3.account_public_access_block", {f: False for f in BPA}, acct_states, {"account_bpa_required": False})),
])
F["S3-03"] = ("cspm.aws.s3.s3_03", [
    case("fail", "FAIL", inp("aws.s3.bucket", {"policy_status": {"is_public": True}}, known("policy_status.is_public"), {"declared_private": True})),
    case("pass", "PASS", inp("aws.s3.bucket", {"policy_status": {"is_public": False}}, known("policy_status.is_public"), {"declared_private": True})),
    case("unknown", "UNKNOWN", inp("aws.s3.bucket", {}, {"policy_status.is_public": "UNKNOWN"}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.s3.bucket", {"policy_status": {"is_public": True}}, known("policy_status.is_public"), {"declared_private": False, "declared_public": True})),
])
F["S3-04"] = ("cspm.aws.s3.s3_04", [
    case("fail", "FAIL", inp("aws.s3.bucket", {"versioning": {"status": "Suspended"}}, known("versioning.status"), {"critical": True})),
    case("pass", "PASS", inp("aws.s3.bucket", {"versioning": {"status": "Enabled"}}, known("versioning.status"), {"critical": True})),
    case("unknown", "UNKNOWN", inp("aws.s3.bucket", {}, {"versioning.status": "ERROR"}, {"critical": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.s3.bucket", {"versioning": {"status": "Disabled"}}, known("versioning.status"), {"critical": False})),
])
enc_ctx = {"allowed_s3_encryption": ["aws:kms", "aws:kms:dsse"]}
F["S3-05"] = ("cspm.aws.s3.s3_05", [
    case("fail", "FAIL", inp("aws.s3.bucket", {"encryption": {"sse_algorithm": "AES256", "source": "aws_default"}}, known("encryption.sse_algorithm", "encryption.source"), enc_ctx)),
    case("pass", "PASS", inp("aws.s3.bucket", {"encryption": {"sse_algorithm": "aws:kms", "source": "explicit"}}, known("encryption.sse_algorithm", "encryption.source"), enc_ctx)),
    case("unknown", "UNKNOWN", inp("aws.s3.bucket", {"encryption": {"source": "explicit"}}, {"encryption.sse_algorithm": "UNKNOWN", "encryption.source": K}, enc_ctx)),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.s3.bucket", {"encryption": {"sse_algorithm": "AES256", "source": "aws_default"}}, known("encryption.sse_algorithm", "encryption.source"), {})),
])
F["S3-06"] = ("cspm.aws.s3.s3_06", [
    case("fail", "FAIL", inp("aws.s3.bucket", {"ownership": {"object_ownership": "ObjectWriter"}}, known("ownership.object_ownership"))),
    case("pass", "PASS", inp("aws.s3.bucket", {"ownership": {"object_ownership": "BucketOwnerEnforced"}}, known("ownership.object_ownership"))),
    case("unknown", "UNKNOWN", inp("aws.s3.bucket", {}, {"ownership.object_ownership": "UNKNOWN"})),
    other("aws.s3.account_public_access_block"),
])
def tag_rule(pid, pkg, typ):
    return (pkg, [
        case("fail", "FAIL", inp(typ, {"tags": {"env": "lab"}}, known("tags"), {"require_owner_tag": True, "owner_tag_key": "owner"})),
        case("pass", "PASS", inp(typ, {"tags": {"owner": "team-a"}}, known("tags"), {"require_owner_tag": True, "owner_tag_key": "owner"})),
        case("unknown", "UNKNOWN", inp(typ, {}, {"tags": "ERROR"}, {"require_owner_tag": True})),
        case("not_applicable", "NOT_APPLICABLE", inp(typ, {"tags": {}}, known("tags"), {"require_owner_tag": False})),
    ])
F["S3-07"] = tag_rule("S3-07", "cspm.aws.s3.s3_07", "aws.s3.bucket")
F["EC2-01"] = ("cspm.aws.ec2.ec2_01", [
    case("fail", "FAIL", inp("aws.ec2.instance", {"network": {"public_ip": True}}, known("network.public_ip"), {"declared_private": True})),
    case("pass", "PASS", inp("aws.ec2.instance", {"network": {"public_ip": False}}, known("network.public_ip"), {"declared_private": True})),
    case("unknown", "UNKNOWN", inp("aws.ec2.instance", {}, {"network.public_ip": "UNKNOWN"}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.ec2.instance", {"network": {"public_ip": True}}, known("network.public_ip"), {"declared_public": True})),
])
md = known("metadata_options.http_tokens", "metadata_options.http_endpoint")
F["EC2-02"] = ("cspm.aws.ec2.ec2_02", [
    case("fail", "FAIL", inp("aws.ec2.instance", {"metadata_options": {"http_tokens": "optional", "http_endpoint": "enabled"}}, md)),
    case("pass", "PASS", inp("aws.ec2.instance", {"metadata_options": {"http_tokens": "required", "http_endpoint": "enabled"}}, md)),
    case("unknown", "UNKNOWN", inp("aws.ec2.instance", {"metadata_options": {"http_endpoint": "enabled"}}, {"metadata_options.http_endpoint": K, "metadata_options.http_tokens": "UNKNOWN"})),
    other("aws.ec2.volume"),
])
F["EC2-03"] = ("cspm.aws.ec2.ec2_03", [
    case("fail", "FAIL", inp("aws.ec2.volume", {"encrypted": False}, known("encrypted"))),
    case("pass", "PASS", inp("aws.ec2.volume", {"encrypted": True}, known("encrypted"))),
    case("unknown", "UNKNOWN", inp("aws.ec2.volume", {}, {"encrypted": "UNKNOWN"})),
    other("aws.ec2.instance"),
])
cidr_ctx = {"approved_ingress_cidrs": ["10.0.0.0/8", "192.168.0.0/16"]}
def rule(cidrs=None, v6=None, desc="d", proto="tcp", fp=443, tp=443):
    return {"protocol": proto, "from_port": fp, "to_port": tp, "cidr_ipv4": cidrs or [], "cidr_ipv6": v6 or [], "description": desc, "source_security_group_ids": []}
F["EC2-04"] = ("cspm.aws.ec2.ec2_04", [
    case("fail", "FAIL", inp("aws.ec2.security_group", {"ingress": [rule(["10.1.0.0/16"]), rule(["0.0.0.0/0"], fp=22, tp=22)]}, known("ingress"), cidr_ctx)),
    case("pass", "PASS", inp("aws.ec2.security_group", {"ingress": [rule(["10.1.0.0/16"]), rule(["192.168.10.0/24"])]}, known("ingress"), cidr_ctx)),
    case("unknown", "UNKNOWN", inp("aws.ec2.security_group", {}, {"ingress": "UNKNOWN"}, cidr_ctx)),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.ec2.security_group", {"ingress": [rule(["0.0.0.0/0"])]}, known("ingress"), {})),
])
F["EC2-05"] = ("cspm.aws.ec2.ec2_05", [
    case("fail", "FAIL", inp("aws.ec2.security_group", {"ingress": [rule(["10.0.0.0/8"], desc="")], "egress": [rule(["0.0.0.0/0"], desc="all out")]}, known("ingress", "egress"))),
    case("pass", "PASS", inp("aws.ec2.security_group", {"ingress": [rule(["10.0.0.0/8"], desc="https from vpc")], "egress": []}, known("ingress", "egress"))),
    case("unknown", "UNKNOWN", inp("aws.ec2.security_group", {"ingress": []}, {"ingress": K, "egress": "UNKNOWN"})),
    other("aws.ec2.subnet"),
])
F["EC2-06"] = tag_rule("EC2-06", "cspm.aws.ec2.ec2_06", "aws.ec2.instance")
links = {"links": {"subnet": "aws:1:eu-central-1:aws.ec2.subnet:subnet-1", "security_groups": ["aws:1:eu-central-1:aws.ec2.security_group:sg-1"]}}
lstates = known("links.subnet", "links.security_groups")
F["EC2-07"] = ("cspm.aws.ec2.ec2_07", [
    case("fail", "FAIL", inp("aws.ec2.instance", links, lstates, {"refs_inventory_complete": True, "unresolved_refs": ["aws:1:eu-central-1:aws.ec2.subnet:subnet-1"]})),
    case("pass", "PASS", inp("aws.ec2.instance", links, lstates, {"refs_inventory_complete": True, "unresolved_refs": []})),
    case("unknown", "UNKNOWN", inp("aws.ec2.instance", links, lstates, {"refs_inventory_complete": False, "unresolved_refs": []})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.ec2.instance", links, lstates, {}, source="terraform")),
])
admin_doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
read_doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::data/*"}]}
F["IAM-01"] = ("cspm.aws.iam.iam_01", [
    case("fail", "FAIL", inp("aws.iam.role", {"inline_policies": [{"name": "all", "document": admin_doc}], "attached_policy_arns": []}, known("inline_policies", "attached_policy_arns"))),
    case("pass", "PASS", inp("aws.iam.policy", {"aws_managed": False, "document": read_doc}, known("aws_managed", "document"))),
    case("unknown", "UNKNOWN", inp("aws.iam.role", {"attached_policy_arns": []}, {"inline_policies": "ERROR", "attached_policy_arns": K})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.iam.policy", {"aws_managed": True, "document": admin_doc}, known("aws_managed", "document"))),
])
F["IAM-02"] = ("cspm.aws.iam.iam_02", [
    case("fail", "FAIL", inp("aws.iam.role", {"permissions_boundary_arn": ""}, known("permissions_boundary_arn"), {"require_boundary": True})),
    case("pass", "PASS", inp("aws.iam.role", {"permissions_boundary_arn": "arn:aws:iam::111122223333:policy/boundary"}, known("permissions_boundary_arn"), {"require_boundary": True})),
    case("unknown", "UNKNOWN", inp("aws.iam.role", {}, {"permissions_boundary_arn": "UNKNOWN"}, {"require_boundary": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.iam.role", {"permissions_boundary_arn": ""}, known("permissions_boundary_arn"), {"require_boundary": False})),
])
def trust(principal, cond=None):
    s = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if cond: s["Condition"] = cond
    return {"Version": "2012-10-17", "Statement": [s]}
tctx = {"allowed_trust_principal_types": ["Service"], "account_id": "111122223333"}
F["IAM-03"] = ("cspm.aws.iam.iam_03", [
    case("fail", "FAIL", inp("aws.iam.role", {"trust_policy": trust({"AWS": "arn:aws:iam::999988887777:root"})}, known("trust_policy"), tctx)),
    case("pass", "PASS", inp("aws.iam.role", {"trust_policy": trust({"Service": "ec2.amazonaws.com"})}, known("trust_policy"), tctx)),
    case("unknown", "UNKNOWN", inp("aws.iam.role", {"trust_policy": trust({"AWS": "arn:aws:iam::999988887777:root"}, {"StringEquals": {"sts:ExternalId": "x"}})}, known("trust_policy"), tctx)),
    other("aws.iam.policy"),
])
F["IAM-04"] = tag_rule("IAM-04", "cspm.aws.iam.iam_04", "aws.iam.role")
F["IAM-05"] = ("cspm.aws.iam.iam_05", [
    case("fail", "FAIL", inp("aws.iam.policy", {"aws_managed": False, "default_version_id": "v3"}, {"aws_managed": K, "default_version_id": K, "document": "ERROR"})),
    case("pass", "PASS", inp("aws.iam.policy", {"aws_managed": False, "default_version_id": "v3", "document": read_doc}, known("aws_managed", "default_version_id", "document"))),
    case("unknown", "UNKNOWN", inp("aws.iam.policy", {}, {"aws_managed": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.iam.policy", {"aws_managed": False, "document": read_doc}, {"aws_managed": K, "document": K, "default_version_id": "NOT_APPLICABLE"}, source="terraform")),
])
# IAM-06 is a coverage rule: an unreadable inventory is its FAIL condition, so its
# "unknown" fixture checks that missing data is reported as a coverage FAIL, never PASS.
F["IAM-06"] = ("cspm.aws.iam.iam_06", [
    case("fail", "FAIL", inp("aws.iam.role", {"attached_policy_arns": []}, {"attached_policy_arns": K, "inline_policies": "ERROR"})),
    case("pass", "PASS", inp("aws.iam.role", {"attached_policy_arns": [], "inline_policies": []}, known("attached_policy_arns", "inline_policies"))),
    case("unknown_is_coverage_fail", "FAIL", inp("aws.iam.role", {}, {"attached_policy_arns": "UNKNOWN", "inline_policies": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.iam.role", {}, {}, source="terraform")),
])
F["RDS-01"] = ("cspm.aws.rds.rds_01", [
    case("fail", "FAIL", inp("aws.rds.instance", {"publicly_accessible": True}, known("publicly_accessible"), {"declared_private": True})),
    case("pass", "PASS", inp("aws.rds.instance", {"publicly_accessible": False}, known("publicly_accessible"), {"declared_private": True})),
    case("unknown", "UNKNOWN", inp("aws.rds.instance", {}, {"publicly_accessible": "UNKNOWN"}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.rds.instance", {"publicly_accessible": True}, known("publicly_accessible"), {"declared_private": False})),
])
F["RDS-02"] = ("cspm.aws.rds.rds_02", [
    case("fail", "FAIL", inp("aws.rds.instance", {"storage_encrypted": False}, known("storage_encrypted"))),
    case("pass", "PASS", inp("aws.rds.instance", {"storage_encrypted": True}, known("storage_encrypted"))),
    case("unknown", "UNKNOWN", inp("aws.rds.instance", {}, {"storage_encrypted": "ERROR"})),
    other("aws.ec2.volume"),
])
F["RDS-03"] = ("cspm.aws.rds.rds_03", [
    case("fail", "FAIL", inp("aws.rds.instance", {"backup_retention_period": 1}, known("backup_retention_period"), {"min_backup_retention_days": 7})),
    case("pass", "PASS", inp("aws.rds.instance", {"backup_retention_period": 7}, known("backup_retention_period"), {"min_backup_retention_days": 7})),
    case("unknown", "UNKNOWN", inp("aws.rds.instance", {}, {"backup_retention_period": "UNKNOWN"}, {"min_backup_retention_days": 7})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.rds.instance", {"backup_retention_period": 0}, known("backup_retention_period"), {})),
])
F["RDS-04"] = ("cspm.aws.rds.rds_04", [
    case("fail", "FAIL", inp("aws.rds.instance", {"deletion_protection": False}, known("deletion_protection"), {"require_deletion_protection": True})),
    case("pass", "PASS", inp("aws.rds.instance", {"deletion_protection": True}, known("deletion_protection"), {"require_deletion_protection": True})),
    case("unknown", "UNKNOWN", inp("aws.rds.instance", {}, {"deletion_protection": "UNKNOWN"}, {"require_deletion_protection": True})),
    case("not_applicable", "NOT_APPLICABLE", inp("aws.rds.instance", {"deletion_protection": False}, known("deletion_protection"), {"require_deletion_protection": False})),
])
F["RDS-05"] = tag_rule("RDS-05", "cspm.aws.rds.rds_05", "aws.rds.instance")
def trail_rule(pkg, field, flag, bad):
    return (pkg, [
        case("fail", "FAIL", inp("aws.cloudtrail.trail", {field: bad}, known(field), {flag: True})),
        case("pass", "PASS", inp("aws.cloudtrail.trail", {field: not bad}, known(field), {flag: True})),
        case("unknown", "UNKNOWN", inp("aws.cloudtrail.trail", {}, {field: "ERROR"}, {flag: True})),
        case("not_applicable", "NOT_APPLICABLE", inp("aws.cloudtrail.trail", {field: bad}, known(field), {flag: False})),
    ])
F["CT-01"] = trail_rule("cspm.aws.cloudtrail.ct_01", "is_logging", "designated_trail", False)
F["CT-02"] = trail_rule("cspm.aws.cloudtrail.ct_02", "is_multi_region_trail", "require_multi_region_trail", False)
F["CT-03"] = trail_rule("cspm.aws.cloudtrail.ct_03", "log_file_validation_enabled", "require_log_file_validation", False)
dstates = known("state", "security_relevant", "baseline_confirmed", "field_path")
def drift(state, confirmed=True, relevant=True):
    return {"state": state, "security_relevant": relevant, "baseline_confirmed": confirmed, "field_path": "versioning.status"}
F["DRIFT-01"] = ("cspm.meta.drift.drift_01", [
    case("fail", "FAIL", inp("cspm.drift.field", drift("DIFFERENT"), dstates)),
    case("pass", "PASS", inp("cspm.drift.field", drift("MATCH"), dstates)),
    case("unknown", "UNKNOWN", inp("cspm.drift.field", drift("UNKNOWN"), dstates)),
    case("not_applicable", "NOT_APPLICABLE", inp("cspm.drift.field", drift("DIFFERENT", confirmed=False), dstates)),
])
cstates = known("status", "required", "collector", "region", "error_code")
def cov(status, required=True, code=""):
    return {"collector": "aws.iam", "region": "global", "status": status, "required": required, "error_code": code}
F["COVER-01"] = ("cspm.meta.coverage.cover_01", [
    case("fail", "FAIL", inp("cspm.coverage", cov("DENIED", code="AccessDenied"), cstates)),
    case("pass", "PASS", inp("cspm.coverage", cov("COMPLETE"), cstates)),
    case("unknown", "UNKNOWN", inp("cspm.coverage", {"collector": "aws.iam"}, {"status": "UNKNOWN", "required": K})),
    case("not_applicable", "NOT_APPLICABLE", inp("cspm.coverage", cov("PARTIAL", required=False), cstates)),
])

# ---- Kubernetes (E1). A null container field is "not set in the spec".
def ctr(name="app", **kw):
    c = {"name": name, "image": "registry.local/app:1.0", "init": False, "privileged": None, "allow_privilege_escalation": None,
         "run_as_non_root": None, "run_as_user": None, "read_only_root_filesystem": None, "capabilities_add": [],
         "capabilities_drop": [], "limits_cpu": True, "limits_memory": True}
    c.update(kw)
    return c
WL = ["containers", "pod_security", "host_network", "host_pid", "host_ipc"]
def wl(containers, pod=None, host=(False, False, False), states=None, system=False):
    attrs = {"containers": containers, "pod_security": pod or {"run_as_non_root": None, "run_as_user": None},
             "host_network": host[0], "host_pid": host[1], "host_ipc": host[2]}
    return inp("k8s.workload", attrs, states if states is not None else known(*WL), {"system_namespace": system}, source="kubernetes")
def wl_rule(pkg, fail, ok, unknown_states):
    return (pkg, [
        case("fail", "FAIL", fail),
        case("pass", "PASS", ok),
        case("unknown", "UNKNOWN", wl([ctr()], states=unknown_states)),
        case("not_applicable", "NOT_APPLICABLE", fail_in_system(fail)),
    ])
def fail_in_system(i):
    j = json.loads(json.dumps(i))
    j["context"]["system_namespace"] = True
    return j
safe = ctr(allow_privilege_escalation=False, run_as_non_root=True, run_as_user=10001, capabilities_drop=["ALL"])
F["K8S-01"] = wl_rule("cspm.kubernetes.workload.k8s_01", wl([ctr(privileged=True)]), wl([safe]), {**known(*WL), "containers": "UNKNOWN"})
F["K8S-02"] = wl_rule("cspm.kubernetes.workload.k8s_02", wl([ctr()]), wl([safe, ctr("init", init=True, allow_privilege_escalation=False)]), {**known(*WL), "containers": "ERROR"})
F["K8S-03"] = wl_rule("cspm.kubernetes.workload.k8s_03", wl([ctr(run_as_user=0)]), wl([ctr()], pod={"run_as_non_root": True, "run_as_user": None}), {**known(*WL), "pod_security": "UNKNOWN"})
F["K8S-04"] = wl_rule("cspm.kubernetes.workload.k8s_04", wl([ctr(limits_cpu=False)]), wl([safe, ctr("init", init=True), ctr("debug", ephemeral=True, limits_cpu=False, limits_memory=False)]), {**known(*WL), "containers": "UNKNOWN"})
F["K8S-05"] = wl_rule("cspm.kubernetes.workload.k8s_05", wl([safe], host=(False, True, False)), wl([safe]), {**known(*WL), "host_ipc": "UNKNOWN"})
F["K8S-06"] = wl_rule("cspm.kubernetes.workload.k8s_06", wl([ctr(capabilities_add=["SYS_ADMIN"])]), wl([ctr(capabilities_add=["NET_BIND_SERVICE"])]), {**known(*WL), "containers": "ERROR"})
SVC = ["service_type", "load_balancer_source_ranges", "external_ips"]
def svc(typ, ranges=(), ips=(), states=None, ctx=None):
    c = {"approved_ingress_cidrs": ["10.0.0.0/8"], "system_namespace": False}
    c.update(ctx or {})
    return inp("k8s.service", {"service_type": typ, "load_balancer_source_ranges": list(ranges), "external_ips": list(ips)},
               states if states is not None else known(*SVC), c, source="kubernetes")
F["K8S-07"] = ("cspm.kubernetes.network.k8s_07", [
    case("fail", "FAIL", svc("NodePort")),
    case("pass", "PASS", svc("LoadBalancer", ranges=["10.20.0.0/16"])),
    case("unknown", "UNKNOWN", svc("LoadBalancer", states={"service_type": K, "load_balancer_source_ranges": "UNKNOWN", "external_ips": K})),
    case("not_applicable", "NOT_APPLICABLE", svc("NodePort", ctx={"declared_public": True})),
])
def role(rules, builtin=False, states=None):
    return inp("k8s.role", {"kind": "ClusterRole", "rules": rules, "builtin": builtin}, states if states is not None else known("rules", "builtin"),
               {"system_namespace": False}, source="kubernetes")
F["K8S-08"] = ("cspm.kubernetes.rbac.k8s_08", [
    case("fail", "FAIL", role([{"api_groups": [""], "resources": ["pods"], "verbs": ["get"]}, {"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}])),
    case("pass", "PASS", role([{"api_groups": [""], "resources": ["pods", "services"], "verbs": ["get", "list"]}])),
    case("unknown", "UNKNOWN", role([], states={"rules": "UNKNOWN", "builtin": K})),
    case("not_applicable", "NOT_APPLICABLE", role([{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}], builtin=True)),
])
def crb(ref, subjects, states=None):
    return inp("k8s.role_binding", {"kind": "ClusterRoleBinding", "role_ref": {"kind": "ClusterRole", "name": ref}, "subjects": subjects, "builtin": False},
               states if states is not None else known("role_ref", "subjects", "builtin"),
               {"approved_admin_subjects": ["Group:system:masters"], "system_namespace": False}, source="kubernetes")
F["K8S-09"] = ("cspm.kubernetes.rbac.k8s_09", [
    case("fail", "FAIL", crb("cluster-admin", [{"kind": "ServiceAccount", "name": "ci", "namespace": "build"}])),
    case("pass", "PASS", crb("cluster-admin", [{"kind": "Group", "name": "system:masters", "namespace": ""}])),
    case("unknown", "UNKNOWN", crb("cluster-admin", [], states={"role_ref": K, "subjects": "UNKNOWN", "builtin": K})),
    case("not_applicable", "NOT_APPLICABLE", crb("view", [{"kind": "User", "name": "dev", "namespace": ""}])),
])
deny = {"name": "default-deny", "selects_all_pods": True, "policy_types": ["Ingress"], "ingress_rules": 0, "egress_rules": 0}
allow = {"name": "allow-web", "selects_all_pods": False, "policy_types": ["Ingress"], "ingress_rules": 1, "egress_rules": 0}
def nsr(policies, states=None, system=False):
    return inp("k8s.namespace", {"name": "shop", "network_policies": policies}, states if states is not None else known("network_policies"),
               {"system_namespace": system}, source="kubernetes")
F["K8S-10"] = ("cspm.kubernetes.network.k8s_10", [
    case("fail", "FAIL", nsr([allow])),
    case("pass", "PASS", nsr([deny, allow])),
    case("unknown", "UNKNOWN", nsr([], states={"network_policies": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", nsr([], system=True)),
])

# ---- Kubernetes C1 (ADR-0011)
def wl2(containers, pod=None, paths=(), os_=None, states=None, system=False):
    attrs = {"containers": containers, "pod_security": pod or {"run_as_non_root": None, "run_as_user": None, "seccomp_profile": None},
             "host_network": False, "host_pid": False, "host_ipc": False, "host_path_volumes": list(paths)}
    if os_: attrs["os"] = os_
    st = states if states is not None else known(*WL, "host_path_volumes", "os")
    return inp("k8s.workload", attrs, st, {"system_namespace": system}, source="kubernetes")
def c1(name="app", **kw):
    return ctr(name, **{"host_ports": [], "seccomp_profile": None, **kw})
F["K8S-11"] = ("cspm.kubernetes.workload.k8s_11", [
    case("fail", "FAIL", wl2([c1()], paths=["/var/run/docker.sock"])),
    case("pass", "PASS", wl2([c1()])),
    case("unknown", "UNKNOWN", wl2([c1()], states={**known(*WL), "host_path_volumes": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", wl2([c1()], paths=["/var/log"], system=True)),
])
F["K8S-12"] = ("cspm.kubernetes.workload.k8s_12", [
    case("fail", "FAIL", wl2([c1(host_ports=[8080])])),
    case("pass", "PASS", wl2([c1(), c1("side")])),
    case("unknown", "UNKNOWN", wl2([ctr()])),  # collected before host ports were recorded
    case("not_applicable", "NOT_APPLICABLE", wl2([c1(host_ports=[53])], system=True)),
])
F["K8S-13"] = ("cspm.kubernetes.workload.k8s_13", [
    case("fail", "FAIL", wl2([c1(), c1("side", seccomp_profile="RuntimeDefault")])),
    case("pass", "PASS", wl2([c1(), c1("side", seccomp_profile="Localhost")], pod={"run_as_non_root": None, "run_as_user": None, "seccomp_profile": "RuntimeDefault"})),
    case("unknown", "UNKNOWN", wl2([c1()], states={**known(*WL), "pod_security": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", wl2([c1()], os_="windows")),
])
F["K8S-14"] = ("cspm.kubernetes.workload.k8s_14", [
    case("fail", "FAIL", wl2([c1(read_only_root_filesystem=True), c1("side")])),
    case("pass", "PASS", wl2([c1(read_only_root_filesystem=True)])),
    case("unknown", "UNKNOWN", wl2([c1()], states={**known(*WL), "containers": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", wl2([c1()], os_="windows")),
])
F["K8S-15"] = ("cspm.kubernetes.workload.k8s_15", [
    case("fail", "FAIL", wl2([c1(image="nginx"), c1("b", image="registry.local:5000/team/app:latest")])),
    case("pass", "PASS", wl2([c1(image="registry.local:5000/team/app:1.4.2"), c1("b", image="nginx@sha256:" + "a" * 64)])),
    case("unknown", "UNKNOWN", wl2([c1()], states={**known(*WL), "containers": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", wl2([c1(image="nginx")], system=True)),
])
ING = ["hosts", "tls_sections", "tls_hosts"]
def ing(hosts, tls_sections, tls_hosts, states=None, system=False):
    return inp("k8s.ingress", {"hosts": hosts, "tls_sections": tls_sections, "tls_hosts": tls_hosts},
               states if states is not None else known(*ING), {"system_namespace": system}, source="kubernetes")
F["K8S-16"] = ("cspm.kubernetes.network.k8s_16", [
    case("fail", "FAIL", ing(["shop.example"], 1, ["www.example"])),
    case("pass", "PASS", ing(["shop.example", "www.example"], 1, ["shop.example", "www.example"])),
    case("unknown", "UNKNOWN", ing(["shop.example"], 0, [], states={**known(*ING), "tls_sections": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", ing(["internal"], 0, [], system=True)),
])

# ---- Azure (E2)
def az(typ, attrs, states, ctx=None):
    return inp(typ, attrs, states, ctx or {}, source="azure")
def az_bool(pkg, typ, field, bad, ctx_fail=None, na=None):
    return (pkg, [
        case("fail", "FAIL", az(typ, {field: bad}, known(field), ctx_fail)),
        case("pass", "PASS", az(typ, {field: not bad}, known(field), ctx_fail)),
        case("unknown", "UNKNOWN", az(typ, {}, {field: "UNKNOWN"}, ctx_fail)),
        na,
    ])
STG = "azure.storage.account"
F["AZ-STG-01"] = az_bool("cspm.azure.storage.az_stg_01", STG, "allow_blob_public_access", True, {},
    case("not_applicable", "NOT_APPLICABLE", az(STG, {"allow_blob_public_access": True}, known("allow_blob_public_access"), {"declared_public": True})))
F["AZ-STG-02"] = az_bool("cspm.azure.storage.az_stg_02", STG, "https_only", False, {}, other("azure.network.nsg"))
F["AZ-STG-03"] = ("cspm.azure.storage.az_stg_03", [
    case("fail", "FAIL", az(STG, {"minimum_tls_version": "TLS1_0"}, known("minimum_tls_version"))),
    case("pass", "PASS", az(STG, {"minimum_tls_version": "TLS1_2"}, known("minimum_tls_version"))),
    case("unknown", "UNKNOWN", az(STG, {}, {"minimum_tls_version": "ERROR"})),
    other("azure.compute.vm"),
])
PNA = ["public_network_access", "network_default_action"]
F["AZ-STG-04"] = ("cspm.azure.storage.az_stg_04", [
    case("fail", "FAIL", az(STG, {"public_network_access": "Enabled", "network_default_action": "Allow"}, known(*PNA), {"declared_private": True})),
    case("pass", "PASS", az(STG, {"public_network_access": "Enabled", "network_default_action": "Deny"}, known(*PNA), {"declared_private": True})),
    case("unknown", "UNKNOWN", az(STG, {"public_network_access": "Enabled"}, {"public_network_access": K, "network_default_action": "UNKNOWN"}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", az(STG, {"public_network_access": "Enabled", "network_default_action": "Allow"}, known(*PNA), {"declared_private": False})),
])
F["AZ-STG-05"] = az_bool("cspm.azure.storage.az_stg_05", STG, "allow_shared_key_access", True, {}, other("azure.compute.vm"))
def nsg_rule(src="Internet", ports=("22",), direction="Inbound", access="Allow", proto="Tcp"):
    return {"name": "r1", "direction": direction, "access": access, "protocol": proto, "priority": 100,
            "source_prefixes": [src], "destination_ports": list(ports)}
NSG = "azure.network.nsg"
F["AZ-NSG-01"] = ("cspm.azure.network.az_nsg_01", [
    case("fail", "FAIL", az(NSG, {"security_rules": [nsg_rule(ports=["3380-3390"])]}, known("security_rules"))),
    case("pass", "PASS", az(NSG, {"security_rules": [nsg_rule(src="10.0.0.0/8"), nsg_rule(ports=["443"]), nsg_rule(access="Deny")]}, known("security_rules"))),
    case("unknown", "UNKNOWN", az(NSG, {}, {"security_rules": "ERROR"})),
    other(STG),
])
F["AZ-NSG-02"] = ("cspm.azure.network.az_nsg_02", [
    case("fail", "FAIL", az(NSG, {"security_rules": [nsg_rule(src="0.0.0.0/0", ports=["*"], proto="*")]}, known("security_rules"))),
    case("pass", "PASS", az(NSG, {"security_rules": [nsg_rule(ports=["80", "443"]), nsg_rule(src="10.0.0.0/8", ports=["*"])]}, known("security_rules"))),
    case("unknown", "UNKNOWN", az(NSG, {}, {"security_rules": "UNKNOWN"})),
    other("azure.compute.vm"),
])
VM = "azure.compute.vm"
F["AZ-VM-01"] = ("cspm.azure.compute.az_vm_01", [
    case("fail", "FAIL", az(VM, {"network": {"public_ip": True}}, known("network.public_ip"), {"declared_private": True})),
    case("pass", "PASS", az(VM, {"network": {"public_ip": False}}, known("network.public_ip"), {"declared_private": True})),
    case("unknown", "UNKNOWN", az(VM, {}, {"network.public_ip": "UNKNOWN"}, {"declared_private": True})),
    case("not_applicable", "NOT_APPLICABLE", az(VM, {"network": {"public_ip": True}}, known("network.public_ip"), {"declared_public": True})),
])
PW = ["os_type", "password_authentication_disabled"]
F["AZ-VM-02"] = ("cspm.azure.compute.az_vm_02", [
    case("fail", "FAIL", az(VM, {"os_type": "Linux", "password_authentication_disabled": False}, known(*PW))),
    case("pass", "PASS", az(VM, {"os_type": "Linux", "password_authentication_disabled": True}, known(*PW))),
    case("unknown", "UNKNOWN", az(VM, {"os_type": "Linux"}, {"os_type": K, "password_authentication_disabled": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", az(VM, {"os_type": "Windows"}, {"os_type": K, "password_authentication_disabled": "NOT_APPLICABLE"})),
])
F["AZ-VM-03"] = az_bool("cspm.azure.compute.az_vm_03", VM, "encryption_at_host", False, {}, other(STG))

# ---- Azure C1 (ADR-0011)
KV = "azure.keyvault.vault"
KVN = ["public_network_access", "network_default_action"]
F["AZ-KV-01"] = az_bool("cspm.azure.keyvault.az_kv_01", KV, "purge_protection", False, {}, other("azure.sql.server"))
F["AZ-KV-02"] = ("cspm.azure.keyvault.az_kv_02", [
    case("fail", "FAIL", az(KV, {"public_network_access": "Enabled", "network_default_action": "Allow"}, known(*KVN))),
    case("pass", "PASS", az(KV, {"public_network_access": "Enabled", "network_default_action": "Deny"}, known(*KVN))),
    case("unknown", "UNKNOWN", az(KV, {"public_network_access": "Enabled"}, {"public_network_access": K, "network_default_action": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", az(KV, {"public_network_access": "Enabled", "network_default_action": "Allow"}, known(*KVN), {"declared_public": True})),
])
SQL = "azure.sql.server"
F["AZ-SQL-01"] = ("cspm.azure.sql.az_sql_01", [
    case("fail", "FAIL", az(SQL, {"public_network_access": "Enabled"}, known("public_network_access"))),
    case("pass", "PASS", az(SQL, {"public_network_access": "Disabled"}, known("public_network_access"))),
    case("unknown", "UNKNOWN", az(SQL, {}, {"public_network_access": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", az(SQL, {"public_network_access": "Enabled"}, known("public_network_access"), {"declared_public": True})),
])
F["AZ-SQL-02"] = ("cspm.azure.sql.az_sql_02", [
    case("fail", "FAIL", az(SQL, {"minimal_tls_version": "1.0"}, known("minimal_tls_version"))),
    case("pass", "PASS", az(SQL, {"minimal_tls_version": "1.2"}, known("minimal_tls_version"))),
    case("unknown", "UNKNOWN", az(SQL, {}, {"minimal_tls_version": "UNKNOWN"})),
    other(KV),
])
F["AZ-APP-01"] = az_bool("cspm.azure.web.az_app_01", "azure.web.site", "https_only", False, {}, other(SQL))

# ---- Coverage extension C1 (ADR-0011)
def aws_bool(pkg, typ, field, bad, na=None, ctx=None):
    return (pkg, [
        case("fail", "FAIL", inp(typ, {field: bad}, known(field), ctx)),
        case("pass", "PASS", inp(typ, {field: not bad}, known(field), ctx)),
        case("unknown", "UNKNOWN", inp(typ, {}, {field: "UNKNOWN"}, ctx)),
        na or other("aws.ec2.vpc"),
    ])
def aws_public(pkg, typ):
    return (pkg, [
        case("fail", "FAIL", inp(typ, {"policy_public": True}, known("policy_public"))),
        case("pass", "PASS", inp(typ, {"policy_public": False}, known("policy_public"))),
        case("unknown", "UNKNOWN", inp(typ, {}, {"policy_public": "UNKNOWN"})),
        case("not_applicable", "NOT_APPLICABLE", inp(typ, {"policy_public": True}, known("policy_public"), {"declared_public": True})),
    ])
KEY = "aws.kms.key"
KS = ["key_manager", "key_spec", "key_state", "rotation_enabled"]
def key(rot, manager="CUSTOMER", spec="SYMMETRIC_DEFAULT", state="Enabled"):
    return {"key_manager": manager, "key_spec": spec, "key_state": state, "rotation_enabled": rot}
F["KMS-01"] = ("cspm.aws.kms.kms_01", [
    case("fail", "FAIL", inp(KEY, key(False), known(*KS))),
    case("pass", "PASS", inp(KEY, key(True), known(*KS))),
    case("unknown", "UNKNOWN", inp(KEY, key(None), {**known("key_manager", "key_spec", "key_state"), "rotation_enabled": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", inp(KEY, key(False, spec="RSA_2048"), known(*KS))),
])
F["KMS-02"] = aws_public("cspm.aws.kms.kms_02", KEY)
FN = "aws.lambda.function"
F["LAMBDA-01"] = aws_public("cspm.aws.lambda.lambda_01", FN)
F["LAMBDA-02"] = ("cspm.aws.lambda.lambda_02", [
    case("fail", "FAIL", inp(FN, {"url_auth_type": "NONE"}, known("url_auth_type"))),
    case("pass", "PASS", inp(FN, {"url_auth_type": "NO_URL"}, known("url_auth_type"))),
    case("unknown", "UNKNOWN", inp(FN, {}, {"url_auth_type": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", inp(FN, {"url_auth_type": "NONE"}, known("url_auth_type"), {"declared_public": True})),
])
F["DDB-01"] = aws_bool("cspm.aws.dynamodb.ddb_01", "aws.dynamodb.table", "point_in_time_recovery", False)
Q = "aws.sqs.queue"
QS = ["sse_sqs_enabled", "kms_master_key_id"]
F["SQS-01"] = aws_public("cspm.aws.sqs.sqs_01", Q)
F["SQS-02"] = ("cspm.aws.sqs.sqs_02", [
    case("fail", "FAIL", inp(Q, {"sse_sqs_enabled": False, "kms_master_key_id": ""}, known(*QS))),
    case("pass", "PASS", inp(Q, {"sse_sqs_enabled": False, "kms_master_key_id": "alias/queues"}, known(*QS))),
    case("unknown", "UNKNOWN", inp(Q, {"kms_master_key_id": ""}, {"sse_sqs_enabled": "UNKNOWN", "kms_master_key_id": K})),
    other("aws.sns.topic"),
])
T = "aws.sns.topic"
F["SNS-01"] = ("cspm.aws.sns.sns_01", [
    case("fail", "FAIL", inp(T, {"kms_master_key_id": ""}, known("kms_master_key_id"))),
    case("pass", "PASS", inp(T, {"kms_master_key_id": "alias/aws/sns"}, known("kms_master_key_id"))),
    case("unknown", "UNKNOWN", inp(T, {}, {"kms_master_key_id": "ERROR"})),
    other(Q),
])
F["SNS-02"] = aws_public("cspm.aws.sns.sns_02", T)
LB = "aws.elbv2.load_balancer"
def lsn(proto, redirect=False, port=80): return {"protocol": proto, "port": port, "redirects_to_https": redirect}
F["ELB-01"] = ("cspm.aws.elb.elb_01", [
    case("fail", "FAIL", inp(LB, {"type": "application", "listeners": [lsn("HTTPS", port=443), lsn("HTTP")]}, known("type", "listeners"))),
    case("pass", "PASS", inp(LB, {"type": "application", "listeners": [lsn("HTTPS", port=443), lsn("HTTP", True)]}, known("type", "listeners"))),
    case("unknown", "UNKNOWN", inp(LB, {"type": "application"}, {"type": K, "listeners": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", inp(LB, {"type": "network", "listeners": [lsn("TCP")]}, known("type", "listeners"))),
])
F["ELB-02"] = ("cspm.aws.elb.elb_02", [
    case("fail", "FAIL", inp(LB, {"type": "application", "drop_invalid_header_fields": False}, known("type", "drop_invalid_header_fields"))),
    case("pass", "PASS", inp(LB, {"type": "application", "drop_invalid_header_fields": True}, known("type", "drop_invalid_header_fields"))),
    case("unknown", "UNKNOWN", inp(LB, {"type": "application"}, {"type": K, "drop_invalid_header_fields": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", inp(LB, {"type": "network"}, {"type": K, "drop_invalid_header_fields": "UNKNOWN"})),
])
F["ELB-03"] = ("cspm.aws.elb.elb_03", [
    case("fail", "FAIL", inp(LB, {"type": "network", "access_logs_enabled": False}, known("type", "access_logs_enabled"))),
    case("pass", "PASS", inp(LB, {"type": "application", "access_logs_enabled": True}, known("type", "access_logs_enabled"))),
    case("unknown", "UNKNOWN", inp(LB, {"type": "application"}, {"type": K, "access_logs_enabled": "UNKNOWN"})),
    case("not_applicable", "NOT_APPLICABLE", inp(LB, {"type": "gateway", "access_logs_enabled": False}, known("type", "access_logs_enabled"))),
])
REPO = "aws.ecr.repository"
F["ECR-01"] = aws_bool("cspm.aws.ecr.ecr_01", REPO, "scan_on_push", False)
F["ECR-02"] = ("cspm.aws.ecr.ecr_02", [
    case("fail", "FAIL", inp(REPO, {"image_tag_mutability": "MUTABLE"}, known("image_tag_mutability"))),
    case("pass", "PASS", inp(REPO, {"image_tag_mutability": "IMMUTABLE"}, known("image_tag_mutability"))),
    case("unknown", "UNKNOWN", inp(REPO, {}, {"image_tag_mutability": "UNKNOWN"})),
    other("aws.eks.cluster"),
])
F["ECR-03"] = aws_public("cspm.aws.ecr.ecr_03", REPO)
EKS = "aws.eks.cluster"
EP = ["endpoint_public_access", "public_access_cidrs"]
F["EKS-01"] = ("cspm.aws.eks.eks_01", [
    case("fail", "FAIL", inp(EKS, {"endpoint_public_access": True, "public_access_cidrs": ["0.0.0.0/0"]}, known(*EP))),
    case("pass", "PASS", inp(EKS, {"endpoint_public_access": True, "public_access_cidrs": ["203.0.113.0/24"]}, known(*EP))),
    case("unknown", "UNKNOWN", inp(EKS, {"endpoint_public_access": True}, {"endpoint_public_access": K, "public_access_cidrs": "UNKNOWN"})),
    other(REPO),
])
F["EKS-02"] = aws_bool("cspm.aws.eks.eks_02", EKS, "secrets_encryption", False)
F["EKS-03"] = ("cspm.aws.eks.eks_03", [
    case("fail", "FAIL", inp(EKS, {"enabled_log_types": ["api"]}, known("enabled_log_types"), {"eks_required_log_types": ["audit"]})),
    case("pass", "PASS", inp(EKS, {"enabled_log_types": ["api", "audit"]}, known("enabled_log_types"), {"eks_required_log_types": ["audit"]})),
    case("unknown", "UNKNOWN", inp(EKS, {}, {"enabled_log_types": "ERROR"}, {"eks_required_log_types": ["audit"]})),
    case("not_applicable", "NOT_APPLICABLE", inp(EKS, {"enabled_log_types": []}, known("enabled_log_types"))),
])
PP = "aws.iam.password_policy"
PF = ["exists", "minimum_password_length", "password_reuse_prevention"]
PCTX = {"min_password_length": 14, "min_password_reuse_prevention": 24}
F["IAM-07"] = ("cspm.aws.iam.iam_07", [
    case("fail", "FAIL", inp(PP, {"exists": True, "minimum_password_length": 8, "password_reuse_prevention": 24}, known(*PF), PCTX)),
    case("pass", "PASS", inp(PP, {"exists": True, "minimum_password_length": 14, "password_reuse_prevention": 24}, known(*PF), PCTX)),
    case("unknown", "UNKNOWN", inp(PP, {"exists": True, "minimum_password_length": 14}, {"exists": K, "minimum_password_length": K, "password_reuse_prevention": "UNKNOWN"}, PCTX)),
    case("not_applicable", "NOT_APPLICABLE", inp(PP, {"exists": False, "minimum_password_length": 0, "password_reuse_prevention": 0}, known(*PF))),
])
SUM = "aws.iam.account_summary"
F["IAM-08"] = aws_bool("cspm.aws.iam.iam_08", SUM, "root_mfa_enabled", False, other("aws.iam.user"))
F["IAM-09"] = aws_bool("cspm.aws.iam.iam_09", SUM, "root_access_keys_present", True, other("aws.iam.user"))
USR = "aws.iam.user"
F["IAM-10"] = ("cspm.aws.iam.iam_10", [
    case("fail", "FAIL", inp(USR, {"console_access": True, "mfa_device_count": 0}, known("console_access", "mfa_device_count"))),
    case("pass", "PASS", inp(USR, {"console_access": True, "mfa_device_count": 1}, known("console_access", "mfa_device_count"))),
    case("unknown", "UNKNOWN", inp(USR, {"console_access": True}, {"console_access": K, "mfa_device_count": "ERROR"})),
    case("not_applicable", "NOT_APPLICABLE", inp(USR, {"console_access": False}, {"console_access": K, "mfa_device_count": "UNKNOWN"})),
])
KCTX = {"max_access_key_age_days": 90}
def akey(status, age): return {"status": status, "age_days": age}
F["IAM-11"] = ("cspm.aws.iam.iam_11", [
    case("fail", "FAIL", inp(USR, {"access_keys": [akey("Active", 120), akey("Inactive", 400)]}, known("access_keys"), KCTX)),
    case("pass", "PASS", inp(USR, {"access_keys": [akey("Active", 30), akey("Inactive", 400)]}, known("access_keys"), KCTX)),
    case("unknown", "UNKNOWN", inp(USR, {}, {"access_keys": "ERROR"}, KCTX)),
    case("not_applicable", "NOT_APPLICABLE", inp(USR, {"access_keys": [akey("Inactive", 400)]}, known("access_keys"), KCTX)),
])
F["EC2-08"] = aws_bool("cspm.aws.ec2.ec2_08", "aws.ec2.account_settings", "ebs_encryption_by_default", False)
F["GD-01"] = aws_bool("cspm.aws.guardduty.gd_01", "aws.guardduty.region_status", "enabled", False)
CFG = "aws.config.region_status"
F["CFG-01"] = ("cspm.aws.config.cfg_01", [
    case("fail", "FAIL", inp(CFG, {"recording": True, "all_supported": False}, known("recording", "all_supported"))),
    case("pass", "PASS", inp(CFG, {"recording": True, "all_supported": True}, known("recording", "all_supported"))),
    case("unknown", "UNKNOWN", inp(CFG, {"all_supported": True}, {"recording": "UNKNOWN", "all_supported": K})),
    other("aws.guardduty.region_status"),
])
CF = "aws.cloudfront.distribution"
F["CF-01"] = ("cspm.aws.cloudfront.cf_01", [
    case("fail", "FAIL", inp(CF, {"viewer_protocol_policies": ["redirect-to-https", "allow-all"]}, known("viewer_protocol_policies"))),
    case("pass", "PASS", inp(CF, {"viewer_protocol_policies": ["redirect-to-https", "https-only"]}, known("viewer_protocol_policies"))),
    case("unknown", "UNKNOWN", inp(CF, {}, {"viewer_protocol_policies": "UNKNOWN"})),
    other("aws.elbv2.load_balancer"),
])

for pid, (pkg, cases) in sorted(F.items()):
    d = os.path.join(OUT, pid)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "data.json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"policy_id": pid, "package": pkg, "cases": cases}, fh, indent=1, sort_keys=True)
        fh.write("\n")
print(len(F), "fixture files")
