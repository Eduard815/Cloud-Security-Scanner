# METADATA
# title: RDS-04 DeletionProtection activ unde e cerut
# description: When the baseline requires it (critical instances by default), DeletionProtection = true.
# custom:
#   policy_id: RDS-04
#   version: 1
#   severity: medium
#   level: V
#   applicable_types: [aws.rds.instance]
#   recommendation: Set deletion_protection = true.
package cspm.aws.rds.rds_04

import data.cspm.lib
import rego.v1

fields := ["deletion_protection"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_REQUIRED_BY_BASELINE"} if not lib.ctx_bool("require_deletion_protection")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("require_deletion_protection")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "DELETION_PROTECTION_DISABLED", "evidence": {"deletion_protection": lib.value("deletion_protection")}} if {
	lib.ctx_bool("require_deletion_protection")
	lib.all_known(fields)
	lib.value("deletion_protection") != true
}

result := {"status": "PASS", "reason_code": "DELETION_PROTECTION_ENABLED"} if {
	lib.ctx_bool("require_deletion_protection")
	lib.all_known(fields)
	lib.value("deletion_protection") == true
}
