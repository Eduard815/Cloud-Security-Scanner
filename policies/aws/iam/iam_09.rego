# METADATA
# title: IAM-09 Fara chei de acces pentru root
# description: The root user has no access keys (CIS AWS 1.4).
# custom:
#   policy_id: IAM-09
#   version: 1
#   severity: critical
#   level: C1
#   applicable_types: [aws.iam.account_summary]
#   recommendation: Delete the root user's access keys.
package cspm.aws.iam.iam_09

import data.cspm.lib
import rego.v1

fields := ["root_access_keys_present"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ROOT_ACCESS_KEYS_PRESENT", "evidence": {"root_access_keys_present": true}} if {
	lib.all_known(fields)
	lib.value("root_access_keys_present") == true
}

result := {"status": "PASS", "reason_code": "NO_ROOT_ACCESS_KEYS"} if {
	lib.all_known(fields)
	lib.value("root_access_keys_present") == false
}
