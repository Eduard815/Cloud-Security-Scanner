# METADATA
# title: 'CT-01 Trail desemnat: IsLogging = true'
# description: A trail designated by the baseline is logging.
# custom:
#   policy_id: CT-01
#   version: 1
#   severity: high
#   level: V
#   applicable_types: [aws.cloudtrail.trail]
#   recommendation: Start logging on the designated trail (enable_logging = true).
package cspm.aws.cloudtrail.ct_01

import data.cspm.lib
import rego.v1

fields := ["is_logging"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DESIGNATED_TRAIL"} if not lib.ctx_bool("designated_trail")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("designated_trail")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "LOGGING_STOPPED", "evidence": {"is_logging": lib.value("is_logging")}} if {
	lib.ctx_bool("designated_trail")
	lib.all_known(fields)
	lib.value("is_logging") != true
}

result := {"status": "PASS", "reason_code": "LOGGING_ACTIVE"} if {
	lib.ctx_bool("designated_trail")
	lib.all_known(fields)
	lib.value("is_logging") == true
}
