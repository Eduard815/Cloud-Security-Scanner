# METADATA
# title: EC2-06 Tag owner pe instanta
# description: When the baseline requires it, the instance carries a non-empty owner tag.
# custom:
#   policy_id: EC2-06
#   version: 1
#   severity: low
#   level: M
#   applicable_types: [aws.ec2.instance]
#   recommendation: Add the owner tag required by the baseline.
package cspm.aws.ec2.ec2_06

import data.cspm.lib
import rego.v1

fields := ["tags"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_REQUIRED_BY_BASELINE"} if not lib.ctx_bool("require_owner_tag")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("require_owner_tag")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "OWNER_TAG_MISSING", "evidence": {"tag_key": lib.owner_key}} if {
	lib.ctx_bool("require_owner_tag")
	lib.all_known(fields)
	not lib.has_owner_tag
}

result := {"status": "PASS", "reason_code": "OWNER_TAG_PRESENT"} if {
	lib.ctx_bool("require_owner_tag")
	lib.all_known(fields)
	lib.has_owner_tag
}
