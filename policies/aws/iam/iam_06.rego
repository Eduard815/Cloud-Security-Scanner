# METADATA
# title: IAM-06 Inventarul politicilor atasate si inline e complet
# description: Coverage evaluation. The attached and inline policy inventory of a live role was read completely. Excluded from precision/recall.
# custom:
#   policy_id: IAM-06
#   version: 1
#   severity: medium
#   level: M
#   coverage_rule: true
#   applicable_types: [aws.iam.role]
#   recommendation: Grant iam:ListAttachedRolePolicies, iam:ListRolePolicies and iam:GetRolePolicy to the scanner role.
package cspm.aws.iam.iam_06

import data.cspm.lib
import rego.v1

fields := ["attached_policy_arns", "inline_policies"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "TERRAFORM_SOURCE"} if lib.terraform_source

result := {"status": "FAIL", "reason_code": "POLICY_INVENTORY_INCOMPLETE", "evidence": {"fields": lib.unknown(fields)}} if {
	not lib.terraform_source
	not lib.all_known(fields)
}

result := {"status": "PASS", "reason_code": "POLICY_INVENTORY_COMPLETE"} if {
	not lib.terraform_source
	lib.all_known(fields)
}
