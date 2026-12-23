# METADATA
# title: ELB-03 Jurnale de acces pentru load balancer
# description: Access logs are enabled on application and network load balancers.
# custom:
#   policy_id: ELB-03
#   version: 1
#   severity: low
#   level: C1
#   applicable_types: [aws.elbv2.load_balancer]
#   recommendation: Enable access_logs with an S3 destination.
package cspm.aws.elb.elb_03

import data.cspm.lib
import rego.v1

scope := ["type"]

fields := ["type", "access_logs_enabled"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(scope) if not lib.all_known(scope)

result := {"status": "NOT_APPLICABLE", "reason_code": "GATEWAY_LOAD_BALANCER"} if {
	lib.all_known(scope)
	lib.value("type") == "gateway"
}

result := lib.unknown_result(fields) if {
	lib.all_known(scope)
	lib.value("type") != "gateway"
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "ACCESS_LOGS_DISABLED", "evidence": {"access_logs_enabled": false}} if {
	lib.all_known(fields)
	lib.value("type") != "gateway"
	lib.value("access_logs_enabled") == false
}

result := {"status": "PASS", "reason_code": "ACCESS_LOGS_ENABLED"} if {
	lib.all_known(fields)
	lib.value("type") != "gateway"
	lib.value("access_logs_enabled") == true
}
