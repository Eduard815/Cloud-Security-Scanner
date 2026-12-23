# EC2-04 v2: a CIDR known at plan time decides FAIL even when the rule set is partly unknown.
package cspm.aws.ec2.ec2_04_test

import rego.v1

import data.cspm.aws.ec2.ec2_04 as p

ctx := {"approved_ingress_cidrs": ["10.0.0.0/8"]}

test_known_open_cidr_fails_despite_unknown_rule_set if {
	r := p.result with input as {"context": ctx, "field_states": {"ingress": "UNKNOWN", "known_ingress_cidrs": "KNOWN"},
		"resource": {"attributes": {"known_ingress_cidrs": ["10.1.0.0/16", "0.0.0.0/0"]}}}
	r.status == "FAIL"
	r.evidence.cidrs == ["0.0.0.0/0"]
	r.evidence.rule_set_partly_unknown == true
}

test_known_approved_cidrs_alone_stay_unknown if {
	r := p.result with input as {"context": ctx, "field_states": {"ingress": "UNKNOWN", "known_ingress_cidrs": "KNOWN"},
		"resource": {"attributes": {"known_ingress_cidrs": ["10.1.0.0/16"]}}}
	r.status == "UNKNOWN"
}

test_fully_known_rule_set_decides_on_the_rules if {
	r := p.result with input as {"context": ctx, "field_states": {"ingress": "KNOWN", "known_ingress_cidrs": "KNOWN"},
		"resource": {"attributes": {"ingress": [{"cidr_ipv4": ["10.2.0.0/16"], "cidr_ipv6": []}], "known_ingress_cidrs": ["10.2.0.0/16"]}}}
	r.status == "PASS"
}
