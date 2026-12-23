# METADATA
# title: K8S-01 Fara containere privilegiate
# description: No container of the workload runs privileged (securityContext.privileged).
# custom:
#   policy_id: K8S-01
#   version: 1
#   severity: critical
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Remove privileged true; grant only the specific capability the container needs.
package cspm.kubernetes.workload.k8s_01

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["containers"]

bad := [c.name | some c in k8s.containers; k8s.field(c, "privileged") == true]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PRIVILEGED_CONTAINER", "evidence": {"containers": bad}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "NO_PRIVILEGED_CONTAINER"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) == 0
}
