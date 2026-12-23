# METADATA
# title: K8S-08 Fara wildcard in Role si ClusterRole
# description: A non-default Role or ClusterRole does not grant wildcard (*) verbs or resources. Built-in roles (kubernetes.io/bootstrapping rbac-defaults) are not applicable; v2 - roles in system namespaces are evaluated too (a custom wildcard role in kube-system is a risk, not noise).
# custom:
#   policy_id: K8S-08
#   version: 2
#   severity: high
#   level: E1
#   applicable_types: [k8s.role]
#   recommendation: List the exact verbs and resources the subject needs.
package cspm.kubernetes.rbac.k8s_08

import data.cspm.lib
import rego.v1

fields := ["rules", "builtin"]

wildcards := {i |
	some i, r in lib.value("rules")
	some x in array.concat(object.get(r, "verbs", []), object.get(r, "resources", []))
	x == "*"
}

skip if {
	lib.known("builtin")
	lib.value("builtin") == true
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "BUILTIN_ROLE"} if skip

result := lib.unknown_result(fields) if {
	not skip
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "RBAC_WILDCARD", "evidence": {"rule_indexes": sort(wildcards)}} if {
	not skip
	lib.all_known(fields)
	count(wildcards) > 0
}

result := {"status": "PASS", "reason_code": "NO_RBAC_WILDCARD"} if {
	not skip
	lib.all_known(fields)
	count(wildcards) == 0
}
