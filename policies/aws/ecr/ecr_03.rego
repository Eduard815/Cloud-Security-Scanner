# METADATA
# title: ECR-03 Politica depozitului ECR nu permite oricui
# description: The repository policy does not allow any principal without a restricting condition.
# custom:
#   policy_id: ECR-03
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.ecr.repository]
#   recommendation: Name the principals in the repository policy or restrict them with aws:PrincipalOrgID.
package cspm.aws.ecr.ecr_03

import data.cspm.lib
import rego.v1

fields := ["policy_public"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "REPOSITORY_POLICY_PUBLIC", "evidence": {"policy_public": true}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("policy_public") == true
}

result := {"status": "PASS", "reason_code": "REPOSITORY_POLICY_NOT_PUBLIC"} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("policy_public") == false
}
