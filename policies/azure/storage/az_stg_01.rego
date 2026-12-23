# METADATA
# title: AZ-STG-01 Acces public anonim la blob dezactivat
# description: A storage account not declared public disallows anonymous blob access (allowBlobPublicAccess false). Null on older accounts is UNKNOWN.
# custom:
#   policy_id: AZ-STG-01
#   version: 1
#   severity: high
#   level: E2
#   applicable_types: [azure.storage.account]
#   recommendation: Set allow_nested_items_to_be_public = false (allowBlobPublicAccess false).
package cspm.azure.storage.az_stg_01

import data.cspm.lib
import rego.v1

fields := ["allow_blob_public_access"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "BLOB_PUBLIC_ACCESS_ALLOWED", "evidence": {"allow_blob_public_access": true}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("allow_blob_public_access") == true
}

result := {"status": "PASS", "reason_code": "BLOB_PUBLIC_ACCESS_DISABLED"} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	lib.value("allow_blob_public_access") == false
}
