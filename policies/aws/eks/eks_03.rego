# METADATA
# title: EKS-03 Jurnalele planului de control EKS activate
# description: The control plane log types required by the baseline are enabled (by default the audit log).
# custom:
#   policy_id: EKS-03
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.eks.cluster]
#   recommendation: Add the required types to enabled_cluster_log_types.
package cspm.aws.eks.eks_03

import data.cspm.lib
import rego.v1

fields := ["enabled_log_types"]

required := object.get(lib.ctx, "eks_required_log_types", [])

missing := [t | some t in required; not t in lib.value("enabled_log_types")]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if count(required) == 0

result := lib.unknown_result(fields) if {
	count(required) > 0
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "CONTROL_PLANE_LOGS_MISSING", "evidence": {"missing": missing}} if {
	count(required) > 0
	lib.all_known(fields)
	count(missing) > 0
}

result := {"status": "PASS", "reason_code": "CONTROL_PLANE_LOGS_ENABLED"} if {
	count(required) > 0
	lib.all_known(fields)
	count(missing) == 0
}
