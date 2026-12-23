# Runs every contract fixture in tests/fixtures/<ID>/data.json against its rule.
# Engine-level cases (resource type not applicable) are covered by the Go contract test.
package cspm.tests.fixtures_test

import rego.v1

status_of(p, inp) := s if {
	p[1] == "aws"
	r := data.cspm.aws[p[2]][p[3]].result with input as inp
	s := r.status
} else := s if {
	p[1] == "meta"
	r := data.cspm.meta[p[2]][p[3]].result with input as inp
	s := r.status
} else := s if {
	p[1] == "kubernetes"
	r := data.cspm.kubernetes[p[2]][p[3]].result with input as inp
	s := r.status
} else := s if {
	p[1] == "azure"
	r := data.cspm.azure[p[2]][p[3]].result with input as inp
	s := r.status
} else := "UNDEFINED"

failures contains msg if {
	some id, fx in data.tests.fixtures
	some c in fx.cases
	not object.get(c, "engine_level", false)
	got := status_of(split(fx.package, "."), c.input)
	got != c.expect
	msg := sprintf("%s/%s: want %s, got %s", [id, c.name, c.expect, got])
}

test_fixtures_loaded if count(data.tests.fixtures) >= 50

test_every_rule_has_four_fixtures if {
	every fx in data.tests.fixtures {
		count(fx.cases) == 4
	}
}

test_all_fixtures_match if {
	print("fixture failures:", failures)
	count(failures) == 0
}
