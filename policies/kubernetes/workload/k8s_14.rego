# METADATA
# title: K8S-14 Sistem de fisiere root read-only
# description: Every container sets readOnlyRootFilesystem true; unset means writable.
# custom:
#   policy_id: K8S-14
#   version: 1
#   severity: low
#   level: C1
#   applicable_types: [k8s.workload]
#   recommendation: Set securityContext.readOnlyRootFilesystem = true and mount writable paths as volumes.
package cspm.kubernetes.workload.k8s_14

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["containers"]

bad := [c.name | some c in k8s.containers; k8s.field(c, "read_only_root_filesystem") != true]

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

result := {"status": "FAIL", "reason_code": "ROOT_FILESYSTEM_WRITABLE", "evidence": {"containers": bad, "defaulted": count([c | some c in k8s.containers; k8s.field(c, "read_only_root_filesystem") == null]) > 0}} if {
	not k8s.system_namespace
	not k8s.windows
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "ROOT_FILESYSTEM_READ_ONLY"} if {
	not k8s.system_namespace
	not k8s.windows
	lib.all_known(fields)
	count(bad) == 0
}
