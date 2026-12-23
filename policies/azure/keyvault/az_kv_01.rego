# METADATA
# title: AZ-KV-01 Protectie la stergere definitiva pentru Key Vault
# description: Purge protection is enabled on the key vault, so deleted vaults and objects cannot be purged during the retention period.
# custom:
#   policy_id: AZ-KV-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [azure.keyvault.vault]
#   recommendation: Set purge_protection_enabled = true.
package cspm.azure.keyvault.az_kv_01

import data.cspm.lib
import rego.v1

fields := ["purge_protection"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "PURGE_PROTECTION_DISABLED", "evidence": {"purge_protection": false}} if {
	lib.all_known(fields)
	lib.value("purge_protection") == false
}

result := {"status": "PASS", "reason_code": "PURGE_PROTECTION_ENABLED"} if {
	lib.all_known(fields)
	lib.value("purge_protection") == true
}
