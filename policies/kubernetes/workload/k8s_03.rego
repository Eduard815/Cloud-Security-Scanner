# METADATA
# title: K8S-03 Rulare ca non-root impusa
# description: Every container is forced to run as non-root (runAsNonRoot true or runAsUser above 0, container or pod level). Otherwise the user depends on the image.
# custom:
#   policy_id: K8S-03
#   version: 1
#   severity: medium
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Set runAsNonRoot true (and a non-zero runAsUser) in the pod or container securityContext.
package cspm.kubernetes.workload.k8s_03

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["containers", "pod_security"]

bad := [c.name | some c in k8s.containers; not k8s.non_root_enforced(c)]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "NON_ROOT_NOT_ENFORCED", "evidence": {"containers": bad}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "NON_ROOT_ENFORCED"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) == 0
}
