# METADATA
# title: EC2-07 Referintele de retea se rezolva intr-un snapshot complet
# description: Subnet, VPC and security group references of a live instance resolve to resources of the same snapshot; an incomplete inventory gives UNKNOWN (inventory gap), never PASS.
# custom:
#   policy_id: EC2-07
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.ec2.instance]
#   recommendation: Re-run the scan with read access to EC2/VPC in the region; investigate references that still do not resolve.
package cspm.aws.ec2.ec2_07

import data.cspm.lib
import rego.v1

fields := ["links.subnet", "links.security_groups"]

unresolved := object.get(lib.ctx, "unresolved_refs", [])

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "TERRAFORM_SOURCE"} if lib.terraform_source

result := lib.unknown_result(fields) if {
	not lib.terraform_source
	not lib.all_known(fields)
}

result := {"status": "UNKNOWN", "reason_code": "INVENTORY_INCOMPLETE"} if {
	not lib.terraform_source
	lib.all_known(fields)
	not lib.ctx_bool("refs_inventory_complete")
}

result := {"status": "FAIL", "reason_code": "UNRESOLVED_NETWORK_REFERENCES", "evidence": {"unresolved": unresolved}} if {
	not lib.terraform_source
	lib.all_known(fields)
	lib.ctx_bool("refs_inventory_complete")
	count(unresolved) > 0
}

result := {"status": "PASS", "reason_code": "REFERENCES_RESOLVED"} if {
	not lib.terraform_source
	lib.all_known(fields)
	lib.ctx_bool("refs_inventory_complete")
	count(unresolved) == 0
}
