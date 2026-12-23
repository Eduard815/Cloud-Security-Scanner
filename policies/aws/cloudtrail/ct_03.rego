# METADATA
# title: CT-03 Log file validation conform baseline-ului
# description: When required by the baseline, log file integrity validation is enabled on the trail.
# custom:
#   policy_id: CT-03
#   version: 1
#   severity: medium
#   level: V
#   applicable_types: [aws.cloudtrail.trail]
#   recommendation: Set enable_log_file_validation = true.
package cspm.aws.cloudtrail.ct_03

import data.cspm.lib
import rego.v1

fields := ["log_file_validation_enabled"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_REQUIRED_BY_BASELINE"} if not lib.ctx_bool("require_log_file_validation")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("require_log_file_validation")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "LOG_FILE_VALIDATION_DISABLED", "evidence": {"log_file_validation_enabled": lib.value("log_file_validation_enabled")}} if {
	lib.ctx_bool("require_log_file_validation")
	lib.all_known(fields)
	lib.value("log_file_validation_enabled") != true
}

result := {"status": "PASS", "reason_code": "LOG_FILE_VALIDATION_ENABLED"} if {
	lib.ctx_bool("require_log_file_validation")
	lib.all_known(fields)
	lib.value("log_file_validation_enabled") == true
}
