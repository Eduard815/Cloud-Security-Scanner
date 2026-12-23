# METADATA
# title: AZ-VM-01 Fara IP public pe VM declarata privata
# description: A virtual machine declared private has no public IP on any of its network interfaces.
# custom:
#   policy_id: AZ-VM-01
#   version: 1
#   severity: high
#   level: E2
#   applicable_types: [azure.compute.vm]
#   recommendation: Remove the public IP from the NIC; reach the VM through Bastion, VPN or a load balancer.
package cspm.azure.compute.az_vm_01

import data.cspm.lib
import rego.v1

fields := ["network.public_ip"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if not lib.ctx_bool("declared_private")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("declared_private")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PUBLIC_IP_ATTACHED", "evidence": {"network.public_ip": true}} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("network.public_ip") == true
}

result := {"status": "PASS", "reason_code": "NO_PUBLIC_IP"} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("network.public_ip") == false
}
