# METADATA
# title: K8S-10 NetworkPolicy default-deny pe ingress
# description: A non-system namespace has a NetworkPolicy that selects every pod and allows no ingress (default deny). Unknown when the policy inventory of the namespace is incomplete.
# custom:
#   policy_id: K8S-10
#   version: 1
#   severity: medium
#   level: E1
#   applicable_types: [k8s.namespace]
#   recommendation: Add a NetworkPolicy with an empty podSelector, policyTypes Ingress and no ingress rules, then allow the flows you need.
package cspm.kubernetes.network.k8s_10

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["network_policies"]

default_deny if {
	some p in lib.value("network_policies")
	p.selects_all_pods == true
	"Ingress" in p.policy_types
	p.ingress_rules == 0
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "NO_DEFAULT_DENY_INGRESS", "evidence": {"network_policies": count(lib.value("network_policies"))}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	not default_deny
}

result := {"status": "PASS", "reason_code": "DEFAULT_DENY_INGRESS"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	default_deny
}
