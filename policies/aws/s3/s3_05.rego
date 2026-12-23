# METADATA
# title: S3-05 Criptarea respecta baseline-ul
# description: The effective encryption type is allowed by the organization baseline. AWS default SSE-S3 is encryption, never "missing"; a stricter baseline is reported as such.
# custom:
#   policy_id: S3-05
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.s3.bucket]
#   recommendation: Configure default bucket encryption with an algorithm allowed by the baseline (for example aws:kms).
package cspm.aws.s3.s3_05

import data.cspm.lib
import rego.v1

fields := ["encryption.sse_algorithm", "encryption.source"]

allowed := object.get(lib.ctx, "allowed_s3_encryption", [])

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NO_BASELINE"} if count(allowed) == 0

result := lib.unknown_result(fields) if {
	count(allowed) > 0
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "ENCRYPTION_BELOW_BASELINE", "evidence": {
	"sse_algorithm": lib.value("encryption.sse_algorithm"),
	"source": lib.value("encryption.source"),
	"allowed": allowed,
}} if {
	count(allowed) > 0
	lib.all_known(fields)
	not lib.value("encryption.sse_algorithm") in allowed
}

result := {"status": "PASS", "reason_code": "ENCRYPTION_MEETS_BASELINE"} if {
	count(allowed) > 0
	lib.all_known(fields)
	lib.value("encryption.sse_algorithm") in allowed
}
