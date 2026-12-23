# METADATA
# title: GD-01 GuardDuty activ in regiune
# description: An enabled GuardDuty detector exists in the region.
# custom:
#   policy_id: GD-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.guardduty.region_status]
#   recommendation: Create or enable the GuardDuty detector in every region in use.
package cspm.aws.guardduty.gd_01

import data.cspm.lib
import rego.v1

fields := ["enabled"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "GUARDDUTY_DISABLED", "evidence": {"enabled": false}} if {
	lib.all_known(fields)
	lib.value("enabled") == false
}

result := {"status": "PASS", "reason_code": "GUARDDUTY_ENABLED"} if {
	lib.all_known(fields)
	lib.value("enabled") == true
}
