# METADATA
# title: IAM-11 Cheile de acces active rotite
# description: Active access keys are younger than the baseline maximum age in days, at observation time (CIS AWS 1.14).
# custom:
#   policy_id: IAM-11
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.iam.user]
#   recommendation: Rotate the access key and deactivate the old one.
package cspm.aws.iam.iam_11

import data.cspm.lib
import rego.v1

fields := ["access_keys"]

max_age := object.get(lib.ctx, "max_access_key_age_days", null)

active := [k | some k in lib.value("access_keys"); k.status == "Active"]

old := [k.age_days | some k in active; k.age_days > max_age]

undated := [k | some k in active; k.age_days < 0]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if not is_number(max_age)

result := lib.unknown_result(fields) if {
	is_number(max_age)
	not lib.all_known(fields)
}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_ACTIVE_KEYS"} if {
	is_number(max_age)
	lib.all_known(fields)
	count(active) == 0
}

result := {"status": "FAIL", "reason_code": "ACCESS_KEY_TOO_OLD", "evidence": {"age_days": old, "max_age_days": max_age}} if {
	is_number(max_age)
	lib.all_known(fields)
	count(old) > 0
}

result := {"status": "UNKNOWN", "reason_code": "KEY_AGE_UNAVAILABLE"} if {
	is_number(max_age)
	lib.all_known(fields)
	count(old) == 0
	count(undated) > 0
}

result := {"status": "PASS", "reason_code": "ACCESS_KEYS_ROTATED"} if {
	is_number(max_age)
	lib.all_known(fields)
	count(active) > 0
	count(old) == 0
	count(undated) == 0
}
