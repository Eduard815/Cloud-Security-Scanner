# METADATA
# title: RDS-03 BackupRetentionPeriod peste minimul local
# description: Automated backup retention is at least the baseline minimum (days).
# custom:
#   policy_id: RDS-03
#   version: 1
#   severity: medium
#   level: V
#   applicable_types: [aws.rds.instance]
#   recommendation: Raise backup_retention_period to at least the baseline minimum.
package cspm.aws.rds.rds_03

import data.cspm.lib
import rego.v1

fields := ["backup_retention_period"]

minimum := object.get(lib.ctx, "min_backup_retention_days", null)

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if not is_number(minimum)

result := lib.unknown_result(fields) if {
	is_number(minimum)
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "BACKUP_RETENTION_TOO_SHORT", "evidence": {"backup_retention_period": lib.value("backup_retention_period"), "minimum": minimum}} if {
	is_number(minimum)
	lib.all_known(fields)
	lib.value("backup_retention_period") < minimum
}

result := {"status": "PASS", "reason_code": "BACKUP_RETENTION_OK"} if {
	is_number(minimum)
	lib.all_known(fields)
	lib.value("backup_retention_period") >= minimum
}
