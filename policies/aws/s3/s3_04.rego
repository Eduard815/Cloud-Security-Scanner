# METADATA
# title: S3-04 Versioning activ pe bucket-ul critic
# description: A bucket declared critical has versioning Enabled; Suspended is not Enabled.
# custom:
#   policy_id: S3-04
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.s3.bucket]
#   remediation_template_id: s3-versioning
#   recommendation: Set the bucket versioning status to Enabled.
package cspm.aws.s3.s3_04

import data.cspm.lib
import rego.v1

fields := ["versioning.status"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_CRITICAL"} if not lib.ctx_bool("critical")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("critical")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "VERSIONING_NOT_ENABLED", "evidence": {"versioning.status": lib.value("versioning.status")}} if {
	lib.ctx_bool("critical")
	lib.all_known(fields)
	lib.value("versioning.status") != "Enabled"
}

result := {"status": "PASS", "reason_code": "VERSIONING_ENABLED"} if {
	lib.ctx_bool("critical")
	lib.all_known(fields)
	lib.value("versioning.status") == "Enabled"
}
