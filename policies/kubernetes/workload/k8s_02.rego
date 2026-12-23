# METADATA
# title: K8S-02 Escaladarea privilegiilor dezactivata
# description: Every container sets allowPrivilegeEscalation false. Unset means allowed (API default); privileged containers always escalate. v2 - pods declared for Windows are not applicable (Linux-only setting).
# custom:
#   policy_id: K8S-02
#   version: 2
#   severity: high
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Set securityContext.allowPrivilegeEscalation false on every container.
package cspm.kubernetes.workload.k8s_02

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["containers"]

bad := [c.name | some c in k8s.containers; k8s.escalation_allowed(c)]

explicit := [c.name | some c in k8s.containers; k8s.escalation_explicit(c)]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

skip if k8s.system_namespace

skip if k8s.windows

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE_OR_WINDOWS"} if skip

result := lib.unknown_result(fields) if {
	not skip
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "PRIVILEGE_ESCALATION_ALLOWED", "evidence": {"containers": bad, "defaulted": count(explicit) == 0}} if {
	not skip
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "PRIVILEGE_ESCALATION_DISABLED"} if {
	not skip
	lib.all_known(fields)
	count(bad) == 0
}
