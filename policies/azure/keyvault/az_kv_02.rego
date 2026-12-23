# METADATA
# title: AZ-KV-02 Key Vault inchis accesului public
# description: Public network access to the key vault is disabled, or its firewall denies by default, unless the vault is declared public.
# custom:
#   policy_id: AZ-KV-02
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [azure.keyvault.vault]
#   recommendation: Disable public network access or set the network ACL default action to Deny with explicit exceptions.
package cspm.azure.keyvault.az_kv_02

import data.cspm.lib
import rego.v1

fields := ["public_network_access", "network_default_action"]

open_to_internet if {
	lib.value("public_network_access") == "Enabled"
	lib.value("network_default_action") == "Allow"
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC"} if lib.ctx_bool("declared_public")

result := lib.unknown_result(fields) if {
	not lib.ctx_bool("declared_public")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "VAULT_PUBLIC_NETWORK_OPEN", "evidence": {"public_network_access": "Enabled", "network_default_action": "Allow"}} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	open_to_internet
}

result := {"status": "PASS", "reason_code": "VAULT_NETWORK_RESTRICTED"} if {
	not lib.ctx_bool("declared_public")
	lib.all_known(fields)
	not open_to_internet
}
