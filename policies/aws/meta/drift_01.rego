# METADATA
# title: DRIFT-01 Camp de securitate diferit de baseline-ul aplicat confirmat
# description: A security-relevant field differs between a baseline confirmed as applied and the live configuration. Without a confirmed baseline the comparison is INTENT_VS_LIVE and this rule does not apply.
# custom:
#   policy_id: DRIFT-01
#   version: 1
#   severity: medium
#   level: V
#   applicable_types: [cspm.drift.field]
#   recommendation: Reconcile the live value with the applied Terraform code (re-apply through the normal pipeline or update the code).
package cspm.meta.drift.drift_01

import data.cspm.lib
import rego.v1

fields := ["state", "security_relevant", "baseline_confirmed"]

field_level_states := {"MATCH", "DIFFERENT", "UNKNOWN"}

applies if {
	lib.value("baseline_confirmed") == true
	lib.value("security_relevant") == true
	lib.value("state") in field_level_states
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_A_CONFIRMED_SECURITY_FIELD"} if {
	lib.all_known(fields)
	not applies
}

result := {"status": "FAIL", "reason_code": "SECURITY_FIELD_DRIFTED", "evidence": {"field_path": lib.value("field_path")}} if {
	lib.all_known(fields)
	applies
	lib.value("state") == "DIFFERENT"
}

result := {"status": "PASS", "reason_code": "MATCHES_BASELINE"} if {
	lib.all_known(fields)
	applies
	lib.value("state") == "MATCH"
}

result := {"status": "UNKNOWN", "reason_code": "LIVE_OR_BASELINE_VALUE_UNKNOWN"} if {
	lib.all_known(fields)
	applies
	lib.value("state") == "UNKNOWN"
}
