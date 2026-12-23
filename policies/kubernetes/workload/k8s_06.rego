# METADATA
# title: K8S-06 Fara capabilitati periculoase
# description: No container adds a dangerous Linux capability (ALL, SYS_ADMIN, NET_ADMIN, NET_RAW, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, SYS_RAWIO, BPF, PERFMON, SYS_BOOT, SETPCAP, MAC_OVERRIDE, MAC_ADMIN). v2 - list extended; pods declared for Windows are not applicable.
# custom:
#   policy_id: K8S-06
#   version: 2
#   severity: high
#   level: E1
#   applicable_types: [k8s.workload]
#   recommendation: Drop the capability; add only narrowly scoped ones (for example NET_BIND_SERVICE).
package cspm.kubernetes.workload.k8s_06

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["containers"]

added := [sprintf("%s:%s", [c.name, cap]) |
	some c in k8s.containers
	some cap in object.get(c, "capabilities_add", [])
	cap in k8s.dangerous_capabilities
]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

skip if k8s.system_namespace

skip if k8s.windows

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE_OR_WINDOWS"} if skip

result := lib.unknown_result(fields) if {
	not skip
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "DANGEROUS_CAPABILITY_ADDED", "evidence": {"capabilities": added}} if {
	not skip
	lib.all_known(fields)
	count(added) > 0
}

result := {"status": "PASS", "reason_code": "NO_DANGEROUS_CAPABILITY"} if {
	not skip
	lib.all_known(fields)
	count(added) == 0
}
