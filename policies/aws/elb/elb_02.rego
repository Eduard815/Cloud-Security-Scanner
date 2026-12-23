# METADATA
# title: ELB-02 ALB elimina antetele HTTP invalide
# description: An application load balancer drops invalid HTTP header fields.
# custom:
#   policy_id: ELB-02
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.elbv2.load_balancer]
#   recommendation: Set drop_invalid_header_fields = true.
package cspm.aws.elb.elb_02

import data.cspm.lib
import rego.v1

scope := ["type"]

fields := ["type", "drop_invalid_header_fields"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(scope) if not lib.all_known(scope)

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_AN_APPLICATION_LOAD_BALANCER"} if {
	lib.all_known(scope)
	lib.value("type") != "application"
}

result := lib.unknown_result(fields) if {
	lib.all_known(scope)
	lib.value("type") == "application"
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "INVALID_HEADERS_FORWARDED", "evidence": {"drop_invalid_header_fields": false}} if {
	lib.all_known(fields)
	lib.value("type") == "application"
	lib.value("drop_invalid_header_fields") == false
}

result := {"status": "PASS", "reason_code": "INVALID_HEADERS_DROPPED"} if {
	lib.all_known(fields)
	lib.value("type") == "application"
	lib.value("drop_invalid_header_fields") == true
}
