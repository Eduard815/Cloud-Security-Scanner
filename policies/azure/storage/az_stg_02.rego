# METADATA
# title: AZ-STG-02 Doar trafic HTTPS
# description: The storage account requires secure transfer (supportsHttpsTrafficOnly true).
# custom:
#   policy_id: AZ-STG-02
#   version: 1
#   severity: medium
#   level: E2
#   applicable_types: [azure.storage.account]
#   recommendation: Set https_traffic_only_enabled = true.
package cspm.azure.storage.az_stg_02

import data.cspm.lib
import rego.v1

fields := ["https_only"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "HTTP_ALLOWED", "evidence": {"https_only": false}} if {
	lib.all_known(fields)
	lib.value("https_only") == false
}

result := {"status": "PASS", "reason_code": "HTTPS_ONLY"} if {
	lib.all_known(fields)
	lib.value("https_only") == true
}
