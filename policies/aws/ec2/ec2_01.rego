# METADATA
# title: EC2-01 Fara IPv4 public pe instanta declarata doar-privata
# description: An instance declared private has no public IPv4 address.
# custom:
#   policy_id: EC2-01
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.ec2.instance]
#   recommendation: Launch the instance without a public IP (associate_public_ip_address = false) in a private subnet.
package cspm.aws.ec2.ec2_01

import data.cspm.lib
import rego.v1

fields := ["network.public_ip"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if not lib.ctx_bool("declared_private")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("declared_private")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PUBLIC_IP_ASSIGNED", "evidence": {"network.public_ip": true}} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("network.public_ip") == true
}

result := {"status": "PASS", "reason_code": "NO_PUBLIC_IP"} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("network.public_ip") == false
}
