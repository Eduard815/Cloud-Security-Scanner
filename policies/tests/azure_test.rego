# Edge cases of the Azure NSG rules: port ranges, protocols, sources and rule direction.
package cspm.azure.azure_test

import rego.v1

import data.cspm.azure.network.az_nsg_01
import data.cspm.azure.network.az_nsg_02

nsg(rules) := {"field_states": {"security_rules": "KNOWN"}, "resource": {"attributes": {"security_rules": rules}}}

rule(src, ports, proto, direction, access) := {
	"name": "r", "direction": direction, "access": access, "protocol": proto, "priority": 100,
	"source_prefixes": [src], "destination_ports": ports,
}

test_range_covering_ssh_is_open if {
	az_nsg_01.result.status == "FAIL" with input as nsg([rule("*", ["20-25"], "Tcp", "Inbound", "Allow")])
}

test_range_not_covering_admin_ports_is_closed if {
	az_nsg_01.result.status == "PASS" with input as nsg([rule("Internet", ["23-3388"], "Tcp", "Inbound", "Allow")])
}

test_udp_only_rule_is_not_ssh_exposure if {
	az_nsg_01.result.status == "PASS" with input as nsg([rule("Internet", ["22"], "Udp", "Inbound", "Allow")])
}

test_outbound_rule_is_ignored if {
	az_nsg_01.result.status == "PASS" with input as nsg([rule("*", ["22"], "*", "Outbound", "Allow")])
}

test_ipv6_any_source_is_internet if {
	az_nsg_01.result.status == "FAIL" with input as nsg([rule("::/0", ["3389"], "*", "Inbound", "Allow")])
}

test_malformed_port_is_not_a_match if {
	az_nsg_01.result.status == "PASS" with input as nsg([rule("Internet", ["ssh"], "Tcp", "Inbound", "Allow")])
}

test_full_range_counts_as_all_ports if {
	az_nsg_02.result.status == "FAIL" with input as nsg([rule("Any", ["0-65535"], "Tcp", "Inbound", "Allow")])
}

test_deny_rule_is_not_exposure if {
	az_nsg_02.result.status == "PASS" with input as nsg([rule("Internet", ["*"], "*", "Inbound", "Deny")])
}
