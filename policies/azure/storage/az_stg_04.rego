# METADATA
# title: AZ-STG-04 Cont declarat privat inchis retelelor publice
# description: A storage account declared private is not reachable from all networks - public network access disabled or the network rules deny by default.
# custom:
#   policy_id: AZ-STG-04
#   version: 1
#   severity: high
#   level: E2
#   applicable_types: [azure.storage.account]
#   recommendation: Set public_network_access_enabled = false, or network_rules default_action = Deny with explicit allowed networks.
package cspm.azure.storage.az_stg_04

import data.cspm.lib
import rego.v1

fields := ["public_network_access", "network_default_action"]

open if {
	lib.value("public_network_access") == "Enabled"
	lib.value("network_default_action") == "Allow"
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if not lib.ctx_bool("declared_private")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("declared_private")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PUBLIC_NETWORK_OPEN", "evidence": {"public_network_access": "Enabled", "network_default_action": "Allow"}} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	open
}

result := {"status": "PASS", "reason_code": "PUBLIC_NETWORK_RESTRICTED"} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	not open
}
