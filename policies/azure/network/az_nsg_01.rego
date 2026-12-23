# METADATA
# title: AZ-NSG-01 SSH sau RDP deschis din Internet
# description: No inbound Allow rule of the NSG admits Internet sources (*, Internet, Any, 0.0.0.0/0, ::/0) to TCP 22 or 3389.
# custom:
#   policy_id: AZ-NSG-01
#   version: 1
#   severity: high
#   level: E2
#   applicable_types: [azure.network.nsg]
#   recommendation: Restrict the source to approved ranges or use Azure Bastion or just-in-time access.
package cspm.azure.network.az_nsg_01

import data.cspm.lib
import data.cspm.azure
import rego.v1

fields := ["security_rules"]

open := [sprintf("%s:%d", [r.name, port]) |
	some r in lib.value("security_rules")
	azure.inbound_allow(r)
	azure.from_internet(r)
	azure.tcp(r)
	some port in [22, 3389]
	azure.port_covered(r, port)
]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ADMIN_PORT_OPEN_TO_INTERNET", "evidence": {"rules": open}} if {
	lib.all_known(fields)
	count(open) > 0
}

result := {"status": "PASS", "reason_code": "ADMIN_PORTS_RESTRICTED"} if {
	lib.all_known(fields)
	count(open) == 0
}
