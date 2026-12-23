# METADATA
# title: CT-02 Trail multi-region conform cerintei
# description: When required by the baseline, the designated trail is multi-region.
# custom:
#   policy_id: CT-02
#   version: 1
#   severity: medium
#   level: V
#   applicable_types: [aws.cloudtrail.trail]
#   recommendation: Set is_multi_region_trail = true on the designated trail.
package cspm.aws.cloudtrail.ct_02

import data.cspm.lib
import rego.v1

fields := ["is_multi_region_trail"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_REQUIRED_BY_BASELINE"} if not lib.ctx_bool("require_multi_region_trail")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("require_multi_region_trail")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "NOT_MULTI_REGION", "evidence": {"is_multi_region_trail": lib.value("is_multi_region_trail")}} if {
	lib.ctx_bool("require_multi_region_trail")
	lib.all_known(fields)
	lib.value("is_multi_region_trail") != true
}

result := {"status": "PASS", "reason_code": "MULTI_REGION"} if {
	lib.ctx_bool("require_multi_region_trail")
	lib.all_known(fields)
	lib.value("is_multi_region_trail") == true
}
