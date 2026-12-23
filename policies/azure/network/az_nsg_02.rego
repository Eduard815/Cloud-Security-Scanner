# METADATA
# title: AZ-NSG-02 Toate porturile deschise din Internet
# description: No inbound Allow rule of the NSG admits Internet sources to every port (* or 0-65535).
# custom:
#   policy_id: AZ-NSG-02
#   version: 1
#   severity: high
#   level: E2
#   applicable_types: [azure.network.nsg]
#   recommendation: Replace the rule with the specific ports the workload serves.
package cspm.azure.network.az_nsg_02

import data.cspm.lib
import data.cspm.azure
import rego.v1

fields := ["security_rules"]

open := [r.name |
	some r in lib.value("security_rules")
	azure.inbound_allow(r)
	azure.from_internet(r)
	azure.all_ports(r)
]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ALL_PORTS_OPEN_TO_INTERNET", "evidence": {"rules": open}} if {
	lib.all_known(fields)
	count(open) > 0
}

result := {"status": "PASS", "reason_code": "NO_ALL_PORTS_RULE"} if {
	lib.all_known(fields)
	count(open) == 0
}
