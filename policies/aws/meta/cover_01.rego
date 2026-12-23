# METADATA
# title: COVER-01 Colector obligatoriu incomplet
# description: Coverage evaluation and operational alert. A collector required by the baseline did not complete in a region. Excluded from precision/recall.
# custom:
#   policy_id: COVER-01
#   version: 1
#   severity: medium
#   level: V
#   coverage_rule: true
#   applicable_types: [cspm.coverage]
#   recommendation: Check the scanner role permissions and the collector error code; see docs/runbooks/access-denied.md.
package cspm.meta.coverage.cover_01

import data.cspm.lib
import rego.v1

fields := ["status", "required"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "NOT_APPLICABLE", "reason_code": "COLLECTOR_NOT_REQUIRED"} if {
	lib.all_known(fields)
	lib.value("required") == false
}

result := {"status": "FAIL", "reason_code": "REQUIRED_COLLECTOR_INCOMPLETE", "evidence": {
	"collector": lib.value("collector"), "region": lib.value("region"),
	"coverage_status": lib.value("status"), "error_code": lib.value("error_code"),
}} if {
	lib.all_known(fields)
	lib.value("required") == true
	lib.value("status") != "COMPLETE"
}

result := {"status": "PASS", "reason_code": "REQUIRED_COLLECTOR_COMPLETE"} if {
	lib.all_known(fields)
	lib.value("required") == true
	lib.value("status") == "COMPLETE"
}
