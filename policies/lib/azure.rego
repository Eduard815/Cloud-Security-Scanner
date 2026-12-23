# METADATA
# title: Azure helpers
# description: NSG rule accessors. Port specifications are "*", "22" or "20-25".
package cspm.azure

import rego.v1

internet_sources := {"*", "internet", "any", "0.0.0.0/0", "::/0"}

inbound_allow(r) if {
	lower(object.get(r, "direction", "")) == "inbound"
	lower(object.get(r, "access", "")) == "allow"
}

from_internet(r) if {
	some p in object.get(r, "source_prefixes", [])
	lower(p) in internet_sources
}

tcp(r) if lower(object.get(r, "protocol", "")) in {"*", "tcp"}

numeric(s) if regex.match(`^[0-9]{1,5}$`, s)

port_covered(r, port) if {
	some s in object.get(r, "destination_ports", [])
	s == "*"
}

port_covered(r, port) if {
	some s in object.get(r, "destination_ports", [])
	numeric(s)
	to_number(s) == port
}

port_covered(r, port) if {
	some s in object.get(r, "destination_ports", [])
	parts := split(s, "-")
	count(parts) == 2
	numeric(parts[0])
	numeric(parts[1])
	to_number(parts[0]) <= port
	port <= to_number(parts[1])
}

all_ports(r) if {
	some s in object.get(r, "destination_ports", [])
	s in {"*", "0-65535"}
}
