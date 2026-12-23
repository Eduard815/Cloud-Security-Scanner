# METADATA
# title: AZ-STG-05 Autorizare cu Shared Key dezactivata
# description: The storage account disallows Shared Key authorization and relies on Entra ID. Null is equivalent to true (documented default, MEDIUM confidence).
# custom:
#   policy_id: AZ-STG-05
#   version: 1
#   severity: medium
#   level: E2
#   applicable_types: [azure.storage.account]
#   recommendation: Set shared_access_key_enabled = false after moving clients to Entra ID.
package cspm.azure.storage.az_stg_05

import data.cspm.lib
import rego.v1

fields := ["allow_shared_key_access"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "SHARED_KEY_ALLOWED", "evidence": {"allow_shared_key_access": true}} if {
	lib.all_known(fields)
	lib.value("allow_shared_key_access") == true
}

result := {"status": "PASS", "reason_code": "SHARED_KEY_DISABLED"} if {
	lib.all_known(fields)
	lib.value("allow_shared_key_access") == false
}
