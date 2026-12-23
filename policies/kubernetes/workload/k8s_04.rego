# METADATA
# title: K8S-04 Limite CPU si memorie
# description: Every application and init container sets CPU and memory limits (v2 - init containers included; ephemeral debug containers cannot set resources). LimitRange defaults are applied to pods at admission and are not read here.
# custom:
#   policy_id: K8S-04
#   version: 2
#   severity: medium
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Set resources.limits.cpu and resources.limits.memory on every container.
package cspm.kubernetes.workload.k8s_04

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["containers"]

no_cpu := [c.name | some c in k8s.limit_containers; k8s.field(c, "limits_cpu") != true]

no_memory := [c.name | some c in k8s.limit_containers; k8s.field(c, "limits_memory") != true]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "LIMITS_MISSING", "evidence": {"without_cpu_limit": no_cpu, "without_memory_limit": no_memory}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(no_cpu) + count(no_memory) > 0
}

result := {"status": "PASS", "reason_code": "LIMITS_SET"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(no_cpu) + count(no_memory) == 0
}
