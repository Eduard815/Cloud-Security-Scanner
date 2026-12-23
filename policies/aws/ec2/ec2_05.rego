# METADATA
# title: EC2-05 Regulile security group au descrieri
# description: Every ingress and egress rule carries a non-empty description.
# custom:
#   policy_id: EC2-05
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.ec2.security_group]
#   recommendation: Add a description to every security group rule.
package cspm.aws.ec2.ec2_05

import data.cspm.lib
import rego.v1

fields := ["ingress", "egress"]

undescribed := count([r |
	some dir in ["ingress", "egress"]
	some r in lib.value(dir)
	trim_space(object.get(r, "description", "")) == ""
])

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "RULES_WITHOUT_DESCRIPTION", "evidence": {"rules_without_description": undescribed}} if {
	lib.all_known(fields)
	undescribed > 0
}

result := {"status": "PASS", "reason_code": "ALL_RULES_DESCRIBED"} if {
	lib.all_known(fields)
	undescribed == 0
}
