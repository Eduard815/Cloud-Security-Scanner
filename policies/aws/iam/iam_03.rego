# METADATA
# title: IAM-03 Trust conform tipului de identitate permis
# description: Principals allowed to assume the role are of permitted types (and trusted accounts). Disallowed principals limited by conditions the scanner does not evaluate give UNKNOWN.
# custom:
#   policy_id: IAM-03
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.iam.role]
#   recommendation: Limit the trust policy to the permitted principal types and accounts.
package cspm.aws.iam.iam_03

import data.cspm.lib
import rego.v1

fields := ["trust_policy"]

allowed_types := object.get(lib.ctx, "allowed_trust_principal_types", ["Service"])

trusted_accounts := {a | some a in object.get(lib.ctx, "trusted_account_ids", [])} | {object.get(lib.ctx, "account_id", "")}

assume_actions := {"sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml", "sts:*", "*"}

assume_stmt(s) if {
	s.Effect == "Allow"
	some a in lib.as_array(object.get(s, "Action", []))
	lower(a) in assume_actions
}

account_of(p) := p if regex.match(`^[0-9]{12}$`, p)

account_of(p) := split(p, ":")[4] if startswith(p, "arn:")

# Principals of one statement that are not permitted.
bad_principals(s) := {x |
	object.get(s, "Principal", null) == "*"
	x := "*"
} | {x |
	p := object.get(s, "Principal", {})
	is_object(p)
	some t, vals in p
	t != "AWS"
	not t in allowed_types
	some v in lib.as_array(vals)
	x := sprintf("%s:%s", [t, v])
} | {x |
	p := object.get(s, "Principal", {})
	is_object(p)
	some v in lib.as_array(object.get(p, "AWS", []))
	not aws_principal_ok(v)
	x := sprintf("AWS:%s", [v])
}

aws_principal_ok(v) if {
	"AWS" in allowed_types
	v != "*"
	account_of(v) in trusted_accounts
}

unconditioned := {x |
	some s in lib.statements(lib.value("trust_policy"))
	assume_stmt(s)
	count(object.get(s, "Condition", {})) == 0
	some x in bad_principals(s)
}

conditioned := {x |
	some s in lib.statements(lib.value("trust_policy"))
	assume_stmt(s)
	count(object.get(s, "Condition", {})) > 0
	some x in bad_principals(s)
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "TRUST_PRINCIPAL_NOT_PERMITTED", "evidence": {"principals": sort(unconditioned)}} if {
	lib.all_known(fields)
	count(unconditioned) > 0
}

result := {"status": "UNKNOWN", "reason_code": "CONDITION_NOT_EVALUATED", "evidence": {"principals": sort(conditioned)}} if {
	lib.all_known(fields)
	count(unconditioned) == 0
	count(conditioned) > 0
}

result := {"status": "PASS", "reason_code": "TRUST_PRINCIPALS_PERMITTED"} if {
	lib.all_known(fields)
	count(unconditioned) == 0
	count(conditioned) == 0
}
