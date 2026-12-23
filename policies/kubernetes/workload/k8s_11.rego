# METADATA
# title: K8S-11 Fara volume hostPath
# description: The pod mounts no hostPath volume (Pod Security Standards, baseline).
# custom:
#   policy_id: K8S-11
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [k8s.workload]
#   recommendation: Replace hostPath volumes with persistent volumes, emptyDir or configMap volumes.
package cspm.kubernetes.workload.k8s_11

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["host_path_volumes"]

bad := lib.value("host_path_volumes")

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "HOST_PATH_VOLUME", "evidence": {"paths": bad}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "NO_HOST_PATH"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) == 0
}
