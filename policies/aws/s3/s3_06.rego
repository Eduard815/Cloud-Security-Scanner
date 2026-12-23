# METADATA
# title: S3-06 Object ownership BucketOwnerEnforced
# description: Object ownership is BucketOwnerEnforced (ACLs disabled). Not observable means UNKNOWN.
# custom:
#   policy_id: S3-06
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.s3.bucket]
#   recommendation: Set object ownership to BucketOwnerEnforced.
package cspm.aws.s3.s3_06

import data.cspm.lib
import rego.v1

fields := ["ownership.object_ownership"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "ACLS_ENABLED", "evidence": {"object_ownership": lib.value("ownership.object_ownership")}} if {
	lib.all_known(fields)
	lib.value("ownership.object_ownership") != "BucketOwnerEnforced"
}

result := {"status": "PASS", "reason_code": "BUCKET_OWNER_ENFORCED"} if {
	lib.all_known(fields)
	lib.value("ownership.object_ownership") == "BucketOwnerEnforced"
}
