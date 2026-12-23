# METADATA
# title: CFG-01 AWS Config inregistreaza toate resursele in regiune
# description: A configuration recorder is recording all supported resource types in the region (CIS AWS 3.5).
# custom:
#   policy_id: CFG-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.config.region_status]
#   recommendation: Create a recorder with all_supported = true and start it.
package cspm.aws.config.cfg_01

import data.cspm.lib
import rego.v1

fields := ["recording", "all_supported"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "CONFIG_NOT_RECORDING_ALL", "evidence": {"recording": lib.value("recording"), "all_supported": lib.value("all_supported")}} if {
	lib.all_known(fields)
	not recording_all
}

result := {"status": "PASS", "reason_code": "CONFIG_RECORDING_ALL"} if {
	lib.all_known(fields)
	recording_all
}

recording_all if {
	lib.value("recording") == true
	lib.value("all_supported") == true
}
