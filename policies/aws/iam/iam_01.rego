# METADATA
# title: IAM-01 Permisiune globala explicita
# description: A role or customer-managed policy explicitly allows Action "*" on Resource "*". Textual indicator only; no effective-access computation.
# custom:
#   policy_id: IAM-01
#   version: 1
#   severity: high
#   level: M
#   applicable_types: [aws.iam.role, aws.iam.policy]
#   recommendation: Replace "*" on "*" with the specific actions and resources the workload needs.
package cspm.aws.iam.iam_01

import data.cspm.lib
import rego.v1

admin_arns := {"arn:aws:iam::aws:policy/AdministratorAccess"}

is_role if input.resource.type == "aws.iam.role"

is_policy if input.resource.type == "aws.iam.policy"

fields := ["inline_policies", "attached_policy_arns"] if is_role

fields := ["aws_managed", "document"] if is_policy

role_global contains object.get(p, "name", "inline-policy") if {
	is_role
	some p in lib.value("inline_policies")
	lib.global_allow(p.document)
}

role_global contains arn if {
	is_role
	some arn in lib.value("attached_policy_arns")
	arn in admin_arns
}

policy_global if {
	is_policy
	lib.global_allow(lib.value("document"))
}

aws_managed_policy if {
	is_policy
	lib.known("aws_managed")
	lib.value("aws_managed") == true
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "AWS_MANAGED_POLICY"} if aws_managed_policy

result := lib.unknown_result(fields) if {
	not aws_managed_policy
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "GLOBAL_ALLOW", "evidence": {"sources": sort(role_global)}} if {
	is_role
	lib.all_known(fields)
	count(role_global) > 0
}

result := {"status": "PASS", "reason_code": "NO_GLOBAL_ALLOW"} if {
	is_role
	lib.all_known(fields)
	count(role_global) == 0
}

result := {"status": "FAIL", "reason_code": "GLOBAL_ALLOW", "evidence": {"sources": ["document"]}} if {
	not aws_managed_policy
	is_policy
	lib.all_known(fields)
	policy_global
}

result := {"status": "PASS", "reason_code": "NO_GLOBAL_ALLOW"} if {
	not aws_managed_policy
	is_policy
	lib.all_known(fields)
	not policy_global
}
