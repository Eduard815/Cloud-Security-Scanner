# METADATA
# title: AZ-VM-03 Criptare la nivel de host
# description: The virtual machine enables encryption at host. Unset means disabled (documented default, MEDIUM confidence).
# custom:
#   policy_id: AZ-VM-03
#   version: 1
#   severity: low
#   level: E2
#   applicable_types: [azure.compute.vm]
#   recommendation: Enable encryption_at_host_enabled = true (requires the EncryptionAtHost feature on the subscription).
package cspm.azure.compute.az_vm_03

import data.cspm.lib
import rego.v1

fields := ["encryption_at_host"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ENCRYPTION_AT_HOST_DISABLED", "evidence": {"encryption_at_host": false}} if {
	lib.all_known(fields)
	lib.value("encryption_at_host") == false
}

result := {"status": "PASS", "reason_code": "ENCRYPTION_AT_HOST_ENABLED"} if {
	lib.all_known(fields)
	lib.value("encryption_at_host") == true
}
