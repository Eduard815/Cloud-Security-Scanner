# METADATA
# title: IAM-07 Politica de parole a contului conform baseline
# description: An account password policy exists with at least the baseline minimum length and reuse prevention (CIS AWS 1.8, 1.9).
# custom:
#   policy_id: IAM-07
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.iam.password_policy]
#   recommendation: Set minimum_password_length and password_reuse_prevention to at least the baseline values.
package cspm.aws.iam.iam_07

import data.cspm.lib
import rego.v1

fields := ["exists", "minimum_password_length", "password_reuse_prevention"]

min_len := object.get(lib.ctx, "min_password_length", null)

min_reuse := object.get(lib.ctx, "min_password_reuse_prevention", null)

has_baseline if {
	is_number(min_len)
	is_number(min_reuse)
}

weak if lib.value("exists") == false

weak if lib.value("minimum_password_length") < min_len

weak if lib.value("password_reuse_prevention") < min_reuse

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if not has_baseline

result := lib.unknown_result(fields) if {
	has_baseline
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PASSWORD_POLICY_WEAK", "evidence": {"exists": lib.value("exists"), "minimum_password_length": lib.value("minimum_password_length"), "password_reuse_prevention": lib.value("password_reuse_prevention"), "min_length": min_len, "min_reuse_prevention": min_reuse}} if {
	has_baseline
	lib.all_known(fields)
	weak
}

result := {"status": "PASS", "reason_code": "PASSWORD_POLICY_OK"} if {
	has_baseline
	lib.all_known(fields)
	not weak
}
