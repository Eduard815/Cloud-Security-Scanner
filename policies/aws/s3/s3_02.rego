# METADATA
# title: S3-02 Block Public Access complet pe cont
# description: When the baseline requires it, the account-level Block Public Access has all four protections enabled. Scored separately from S3-01.
# custom:
#   policy_id: S3-02
#   version: 1
#   severity: high
#   level: M
#   applicable_types: [aws.s3.account_public_access_block]
#   recommendation: Enable all four account-level S3 Block Public Access settings.
package cspm.aws.s3.s3_02

import data.cspm.lib
import rego.v1

fields := ["block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"]

missing := [f | some f in fields; lib.value(f) != true]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_REQUIRED_BY_BASELINE"} if not lib.ctx_bool("account_bpa_required")

result := lib.unknown_result(fields) if {
	lib.ctx_bool("account_bpa_required")
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "ACCOUNT_PUBLIC_ACCESS_NOT_BLOCKED", "evidence": {"missing_flags": missing}} if {
	lib.ctx_bool("account_bpa_required")
	lib.all_known(fields)
	count(missing) > 0
}

result := {"status": "PASS", "reason_code": "ALL_FLAGS_ENABLED"} if {
	lib.ctx_bool("account_bpa_required")
	lib.all_known(fields)
	count(missing) == 0
}
