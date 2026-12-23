# METADATA
# title: IAM-02 Permissions boundary prezent unde e cerut
# description: Roles for which the baseline requires a permissions boundary have one.
# custom:
#   policy_id: IAM-02
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.iam.role]
#   recommendation: Attach the organization's permissions boundary to the role.
package cspm.aws.iam.iam_02

import data.cspm.lib
import rego.v1

fields := ["permissions_boundary_arn"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "BOUNDARY_NOT_REQUIRED"} if not lib.ctx_bool("require_boundary")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("require_boundary")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "BOUNDARY_MISSING"} if {
	lib.ctx_bool("require_boundary")
	lib.all_known(fields)
	lib.value("permissions_boundary_arn") == ""
}

result := {"status": "PASS", "reason_code": "BOUNDARY_PRESENT", "evidence": {"permissions_boundary_arn": lib.value("permissions_boundary_arn")}} if {
	lib.ctx_bool("require_boundary")
	lib.all_known(fields)
	lib.value("permissions_boundary_arn") != ""
}
