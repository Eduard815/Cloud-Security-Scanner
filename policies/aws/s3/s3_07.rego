# METADATA
# title: S3-07 Tag owner pe bucket
# description: When the baseline requires it, the bucket carries a non-empty owner tag.
# custom:
#   policy_id: S3-07
#   version: 1
#   severity: low
#   level: M
#   applicable_types: [aws.s3.bucket]
#   recommendation: Add the owner tag required by the baseline.
package cspm.aws.s3.s3_07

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
