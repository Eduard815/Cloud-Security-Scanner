# METADATA
# title: EKS-01 Endpoint public EKS restrictionat
# description: The cluster's public API endpoint, when enabled, is not open to 0.0.0.0/0 or ::/0.
# custom:
#   policy_id: EKS-01
#   version: 1
#   severity: high
#   level: C1
#   applicable_types: [aws.eks.cluster]
#   recommendation: Disable endpoint_public_access or list specific public_access_cidrs.
package cspm.aws.eks.eks_01

import data.cspm.lib
import rego.v1

fields := ["endpoint_public_access", "public_access_cidrs"]

open_cidrs := [c | some c in lib.value("public_access_cidrs"); c in {"0.0.0.0/0", "::/0"}]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "PUBLIC_ENDPOINT_OPEN", "evidence": {"public_access_cidrs": open_cidrs}} if {
	lib.all_known(fields)
	lib.value("endpoint_public_access") == true
	count(open_cidrs) > 0
}

result := {"status": "PASS", "reason_code": "ENDPOINT_PRIVATE_OR_RESTRICTED"} if {
	lib.all_known(fields)
	not open_endpoint
}

open_endpoint if {
	lib.value("endpoint_public_access") == true
	count(open_cidrs) > 0
}
