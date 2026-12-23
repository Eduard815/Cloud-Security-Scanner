# METADATA
# title: IAM-10 MFA pentru utilizatorii IAM cu acces in consola
# description: An IAM user with a console password has at least one MFA device (CIS AWS 1.10).
# custom:
#   policy_id: IAM-10
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.iam.user]
#   recommendation: Register an MFA device for the user or remove the console password.
package cspm.aws.iam.iam_10

import data.cspm.lib
import rego.v1

scope := ["console_access"]

fields := ["console_access", "mfa_device_count"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(scope) if not lib.all_known(scope)

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_CONSOLE_ACCESS"} if {
	lib.all_known(scope)
	lib.value("console_access") == false
}

result := lib.unknown_result(fields) if {
	lib.value("console_access") == true
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "CONSOLE_USER_WITHOUT_MFA", "evidence": {"mfa_device_count": 0}} if {
	lib.all_known(fields)
	lib.value("console_access") == true
	lib.value("mfa_device_count") == 0
}

result := {"status": "PASS", "reason_code": "CONSOLE_USER_HAS_MFA"} if {
	lib.all_known(fields)
	lib.value("console_access") == true
	lib.value("mfa_device_count") > 0
}
