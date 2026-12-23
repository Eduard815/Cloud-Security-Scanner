# METADATA
# title: S3-03 Policy status nepublic pe bucket-ul declarat privat
# description: The bucket policy status of a bucket declared private is not public.
# custom:
#   policy_id: S3-03
#   version: 1
#   severity: high
#   level: M
#   applicable_types: [aws.s3.bucket]
#   recommendation: Remove statements granting access to "*" principals without restrictive conditions.
package cspm.aws.s3.s3_03

import data.cspm.lib
import rego.v1

fields := ["policy_status.is_public"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if not lib.ctx_bool("declared_private")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("declared_private")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "POLICY_STATUS_PUBLIC", "evidence": {"policy_status.is_public": true}} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("policy_status.is_public") == true
}

result := {"status": "PASS", "reason_code": "POLICY_STATUS_NOT_PUBLIC"} if {
	lib.ctx_bool("declared_private")
	lib.all_known(fields)
	lib.value("policy_status.is_public") == false
}
