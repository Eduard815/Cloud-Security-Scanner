# METADATA
# title: LAMBDA-01 Politica functiei Lambda nu permite oricui
# description: The function's resource policy does not let any principal invoke it without a restricting condition.
# custom:
#   policy_id: LAMBDA-01
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.lambda.function]
#   recommendation: Remove the public permission or restrict it with source_arn, source_account or principal_org_id.
package cspm.aws.lambda.lambda_01

import data.cspm.lib
import rego.v1

fields := ["policy_public"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "FUNCTION_POLICY_PUBLIC", "evidence": {"policy_public": true}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("policy_public") == true
}

result := {"status": "PASS", "reason_code": "FUNCTION_POLICY_NOT_PUBLIC"} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("policy_public") == false
}
