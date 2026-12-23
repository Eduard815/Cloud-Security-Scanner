# METADATA
# title: IAM-08 MFA activ pe utilizatorul root
# description: The root user has MFA enabled (CIS AWS 1.5).
# custom:
#   policy_id: IAM-08
#   version: 1
#   severity: critical
#   level: C1
#   applicable_types: [aws.iam.account_summary]
#   recommendation: Enable MFA for the root user.
package cspm.aws.iam.iam_08

import data.cspm.lib
import rego.v1

fields := ["root_mfa_enabled"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ROOT_WITHOUT_MFA", "evidence": {"root_mfa_enabled": false}} if {
	lib.all_known(fields)
	lib.value("root_mfa_enabled") == false
}

result := {"status": "PASS", "reason_code": "ROOT_MFA_ENABLED"} if {
	lib.all_known(fields)
	lib.value("root_mfa_enabled") == true
}
