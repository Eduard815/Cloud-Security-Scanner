# METADATA
# title: AZ-STG-03 TLS minim 1.2
# description: The storage account rejects TLS versions below 1.2. An unset minimumTlsVersion is interpreted as TLS 1.0 (documented default, MEDIUM confidence).
# custom:
#   policy_id: AZ-STG-03
#   version: 1
#   severity: medium
#   level: E2
#   applicable_types: [azure.storage.account]
#   recommendation: Set min_tls_version = TLS1_2.
package cspm.azure.storage.az_stg_03

import data.cspm.lib
import rego.v1

fields := ["minimum_tls_version"]

weak := {"TLS1_0", "TLS1_1"}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "WEAK_TLS_ALLOWED", "evidence": {"minimum_tls_version": lib.value("minimum_tls_version")}} if {
	lib.all_known(fields)
	lib.value("minimum_tls_version") in weak
}

result := {"status": "PASS", "reason_code": "TLS12_REQUIRED"} if {
	lib.all_known(fields)
	not lib.value("minimum_tls_version") in weak
}
