# METADATA
# title: K8S-05 Fara namespace-uri ale nodului
# description: The pod does not share the node network, PID or IPC namespace (hostNetwork, hostPID, hostIPC).
# custom:
#   policy_id: K8S-05
#   version: 1
#   severity: high
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Remove hostNetwork, hostPID and hostIPC from the pod spec.
package cspm.kubernetes.workload.k8s_05

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["host_network", "host_pid", "host_ipc"]

shared := [f | some f in fields; lib.value(f) == true]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "HOST_NAMESPACE_SHARED", "evidence": {"shared": shared}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(shared) > 0
}

result := {"status": "PASS", "reason_code": "HOST_NAMESPACES_ISOLATED"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(shared) == 0
}
