# METADATA
# title: K8S-12 Fara porturi hostPort
# description: No container binds a hostPort (Pod Security Standards, baseline).
# custom:
#   policy_id: K8S-12
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [k8s.workload]
#   recommendation: Remove hostPort and expose the workload through a Service.
package cspm.kubernetes.workload.k8s_12

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["containers"]

bad := [c.name | some c in k8s.containers; count(object.get(c, "host_ports", [])) > 0]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

missing := [c.name | some c in k8s.containers; not "host_ports" in object.keys(c)]

result := {"status": "UNKNOWN", "reason_code": "FIELD_NOT_COLLECTED", "fields": ["containers.host_ports"]} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(missing) > 0
}

result := {"status": "FAIL", "reason_code": "HOST_PORT_USED", "evidence": {"containers": bad}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(missing) == 0
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "NO_HOST_PORT"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(missing) == 0
	count(bad) == 0
}
