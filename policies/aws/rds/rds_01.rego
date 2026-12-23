# METADATA
# title: RDS-01 Instanta RDS declarata privata nu e publica
# description: An RDS instance declared private has PubliclyAccessible = false.
# custom:
#   policy_id: RDS-01
#   version: 1
#   severity: high
#   level: V
#   applicable_types: [aws.rds.instance]
#   recommendation: Set publicly_accessible = false and place the instance in private subnets.
package cspm.aws.rds.rds_01

import data.cspm.lib
import rego.v1

fields := ["publicly_accessible"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if not lib.ctx_bool("declared_private")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("declared_private")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PUBLICLY_ACCESSIBLE", "evidence": {"publicly_accessible": lib.value("publicly_accessible")}} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("publicly_accessible") != false
}

result := {"status": "PASS", "reason_code": "NOT_PUBLICLY_ACCESSIBLE"} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("publicly_accessible") == false
}
