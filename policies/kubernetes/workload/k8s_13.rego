# METADATA
# title: K8S-13 Profil seccomp RuntimeDefault sau Localhost
# description: Every container runs with the RuntimeDefault or a Localhost seccomp profile, set on the container or the pod (Pod Security Standards, restricted). Unset means Unconfined.
# custom:
#   policy_id: K8S-13
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [k8s.workload]
#   recommendation: Set securityContext.seccompProfile.type = RuntimeDefault on the pod.
package cspm.kubernetes.workload.k8s_13

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["containers", "pod_security"]

bad := [c.name | some c in k8s.containers; not k8s.effective(c, "seccomp_profile") in {"RuntimeDefault", "Localhost"}]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := {"status": "NOT_APPLICABLE", "reason_code": "WINDOWS_POD"} if {
	not k8s.system_namespace
	k8s.windows
}

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not k8s.windows
	not lib.all_known(fields)
}

missing := [c.name | some c in k8s.containers; not "seccomp_profile" in object.keys(c)]

result := {"status": "UNKNOWN", "reason_code": "FIELD_NOT_COLLECTED", "fields": ["containers.seccomp_profile"]} if {
	not k8s.system_namespace
	not k8s.windows
	lib.all_known(fields)
	count(missing) > 0
}

result := {"status": "FAIL", "reason_code": "SECCOMP_NOT_ENFORCED", "evidence": {"containers": bad, "defaulted": count([c | some c in k8s.containers; k8s.effective(c, "seccomp_profile") == null]) > 0}} if {
	not k8s.system_namespace
	not k8s.windows
	lib.all_known(fields)
	count(missing) == 0
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "SECCOMP_ENFORCED"} if {
	not k8s.system_namespace
	not k8s.windows
	lib.all_known(fields)
	count(missing) == 0
	count(bad) == 0
}
