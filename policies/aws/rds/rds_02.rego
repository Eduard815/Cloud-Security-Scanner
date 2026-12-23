# METADATA
# title: RDS-02 StorageEncrypted = true
# description: RDS instance storage is encrypted at rest.
# custom:
#   policy_id: RDS-02
#   version: 1
#   severity: high
#   level: V
#   applicable_types: [aws.rds.instance]
#   recommendation: Create the instance with storage_encrypted = true (existing instances need a snapshot restore).
package cspm.aws.rds.rds_02

import data.cspm.lib
import rego.v1

fields := ["storage_encrypted"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "STORAGE_NOT_ENCRYPTED", "evidence": {"storage_encrypted": false}} if {
	lib.all_known(fields)
	lib.value("storage_encrypted") == false
}

result := {"status": "PASS", "reason_code": "STORAGE_ENCRYPTED"} if {
	lib.all_known(fields)
	lib.value("storage_encrypted") == true
}
