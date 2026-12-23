# METADATA
# title: EC2-04 Ingress in CIDR-urile aprobate
# description: Every CIDR in security group ingress rules is contained in an approved CIDR from the baseline. v2 - a CIDR known at plan time outside the approved list is a FAIL even when another part of the rule set (a referenced group id) is known only after apply; rules only allow, so the known part is enough.
# custom:
#   policy_id: EC2-04
#   version: 2
#   severity: medium
#   level: M
#   applicable_types: [aws.ec2.security_group]
#   recommendation: Restrict ingress sources to the approved CIDR ranges or to security group references.
package cspm.aws.ec2.ec2_04

import data.cspm.lib
import rego.v1

fields := ["ingress"]

approved := object.get(lib.ctx, "approved_ingress_cidrs", [])

rule_cidrs(r) := array.concat(lib.as_array(object.get(r, "cidr_ipv4", [])), lib.as_array(object.get(r, "cidr_ipv6", [])))

approved_cidr(c) if {
	some a in approved
	net.cidr_contains(a, c)
}

violations := sort({c |
	some r in lib.value("ingress")
	some c in rule_cidrs(r)
	not approved_cidr(c)
})

# Terraform plans: CIDRs known at plan time while the rule set as a whole is not.
known_violations := sort({c |
	some c in lib.value("known_ingress_cidrs")
	not approved_cidr(c)
})

partial_fail if {
	not lib.all_known(fields)
	lib.known("known_ingress_cidrs")
	count(known_violations) > 0
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if count(approved) == 0

result := lib.unknown_result(fields) if {
	count(approved) > 0
	not lib.all_known(fields)
	not partial_fail
}

result := {"status": "FAIL", "reason_code": "KNOWN_INGRESS_OUTSIDE_APPROVED_CIDRS", "evidence": {"cidrs": known_violations, "rule_set_partly_unknown": true}} if {
	count(approved) > 0
	partial_fail
}

result := {"status": "FAIL", "reason_code": "INGRESS_OUTSIDE_APPROVED_CIDRS", "evidence": {"cidrs": violations}} if {
	count(approved) > 0
	lib.all_known(fields)
	count(violations) > 0
}

result := {"status": "PASS", "reason_code": "INGRESS_WITHIN_APPROVED_CIDRS"} if {
	count(approved) > 0
	lib.all_known(fields)
	count(violations) == 0
}
