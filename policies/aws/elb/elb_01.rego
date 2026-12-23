# METADATA
# title: ELB-01 ALB redirectioneaza HTTP catre HTTPS
# description: Every HTTP listener of an application load balancer redirects to HTTPS.
# custom:
#   policy_id: ELB-01
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.elbv2.load_balancer]
#   recommendation: Make the HTTP listener's default action a redirect to HTTPS, or remove it.
package cspm.aws.elb.elb_01

import data.cspm.lib
import rego.v1

scope := ["type"]

fields := ["type", "listeners"]

plain := [l | some l in lib.value("listeners"); l.protocol == "HTTP"; l.redirects_to_https != true]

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

result := {"status": "FAIL", "reason_code": "HTTP_LISTENER_WITHOUT_REDIRECT", "evidence": {"ports": [l.port | some l in plain]}} if {
	lib.all_known(fields)
	lib.value("type") == "application"
	count(plain) > 0
}

result := {"status": "PASS", "reason_code": "HTTPS_OR_REDIRECT"} if {
	lib.all_known(fields)
	lib.value("type") == "application"
	count(plain) == 0
}
