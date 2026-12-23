# METADATA
# title: KMS-01 Rotatie automata pentru cheile KMS ale clientului
# description: Enabled customer-managed symmetric KMS keys have automatic rotation enabled (CIS AWS 3.6).
# custom:
#   policy_id: KMS-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.kms.key]
#   recommendation: Set enable_key_rotation = true.
package cspm.aws.kms.kms_01

import data.cspm.lib
import rego.v1

scope := ["key_manager", "key_spec", "key_state"]

fields := array.concat(scope, ["rotation_enabled"])

rotatable if {
	lib.value("key_manager") == "CUSTOMER"
	lib.value("key_spec") == "SYMMETRIC_DEFAULT"
	lib.value("key_state") == "Enabled"
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(scope) if not lib.all_known(scope)

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_AN_ENABLED_CUSTOMER_SYMMETRIC_KEY"} if {
	lib.all_known(scope)
	not rotatable
}

result := lib.unknown_result(fields) if {
	lib.all_known(scope)
	rotatable
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "ROTATION_DISABLED", "evidence": {"rotation_enabled": false}} if {
	lib.all_known(fields)
	rotatable
	lib.value("rotation_enabled") == false
}

result := {"status": "PASS", "reason_code": "ROTATION_ENABLED"} if {
	lib.all_known(fields)
	rotatable
	lib.value("rotation_enabled") == true
}
