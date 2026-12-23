# METADATA
# title: Shared helpers for CSPM policies
# description: Input accessors and result builders. Every rule checks that the
#   fields it needs are KNOWN before deciding PASS or FAIL.
package cspm.lib

import rego.v1

attrs := object.get(object.get(input, "resource", {}), "attributes", {})

ctx := object.get(input, "context", {})

states := object.get(input, "field_states", {})

# Fields whose state is not KNOWN (absent counts as UNKNOWN).
unknown(fields) := [f | some f in fields; object.get(states, f, "UNKNOWN") != "KNOWN"]

all_known(fields) if count(unknown(fields)) == 0

known(field) if object.get(states, field, "UNKNOWN") == "KNOWN"

# Value at a dotted attribute path, or null.
value(path) := object.get(attrs, split(path, "."), null)

ctx_bool(k) if object.get(ctx, k, false) == true

unknown_result(fields) := {"status": "UNKNOWN", "reason_code": "FIELDS_UNAVAILABLE", "fields": unknown(fields)}

terraform_source if object.get(ctx, "source", "") == "terraform"

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# Owner tag present (key from context, default "owner").
owner_key := object.get(ctx, "owner_tag_key", "owner")

has_owner_tag if {
	t := value("tags")
	is_object(t)
	object.get(t, owner_key, "") != ""
}

# IAM policy statements, whether Statement is an object or an array.
statements(doc) := doc.Statement if is_array(doc.Statement)

statements(doc) := [doc.Statement] if is_object(doc.Statement)

global_allow(doc) if {
	some s in statements(doc)
	s.Effect == "Allow"
	"*" in as_array(object.get(s, "Action", []))
	"*" in as_array(object.get(s, "Resource", []))
}
