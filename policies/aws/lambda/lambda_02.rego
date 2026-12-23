# METADATA
# title: LAMBDA-02 URL-ul functiei Lambda cere autentificare
# description: A function URL uses AWS_IAM authorization, unless the function is declared public.
# custom:
#   policy_id: LAMBDA-02
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.lambda.function]
#   recommendation: Set authorization_type = AWS_IAM on the function URL, or remove the URL.
package cspm.aws.lambda.lambda_02

import data.cspm.lib
import rego.v1

fields := ["url_auth_type"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "FUNCTION_URL_WITHOUT_AUTH", "evidence": {"url_auth_type": "NONE"}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("url_auth_type") == "NONE"
}

result := {"status": "PASS", "reason_code": "FUNCTION_URL_AUTHENTICATED_OR_ABSENT", "evidence": {"url_auth_type": lib.value("url_auth_type")}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("url_auth_type") != "NONE"
}
