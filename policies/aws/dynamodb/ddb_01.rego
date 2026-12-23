# METADATA
# title: DDB-01 Point-in-time recovery activ pe tabelele DynamoDB
# description: Point-in-time recovery is enabled on the table.
# custom:
#   policy_id: DDB-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.dynamodb.table]
#   recommendation: Enable point_in_time_recovery.
package cspm.aws.dynamodb.ddb_01

import data.cspm.lib
import rego.v1

fields := ["point_in_time_recovery"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "PITR_DISABLED", "evidence": {"point_in_time_recovery": false}} if {
	lib.all_known(fields)
	lib.value("point_in_time_recovery") == false
}

result := {"status": "PASS", "reason_code": "PITR_ENABLED"} if {
	lib.all_known(fields)
	lib.value("point_in_time_recovery") == true
}
