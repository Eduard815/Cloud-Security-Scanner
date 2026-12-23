# METADATA
# title: S3-01 Block Public Access complet pe bucket-ul declarat privat
# description: A bucket declared private must have all four Block Public Access flags enabled at bucket level.
# custom:
#   policy_id: S3-01
#   version: 1
#   severity: high
#   level: M
#   applicable_types: [aws.s3.bucket]
#   remediation_template_id: s3-block-public-access
#   recommendation: Enable block_public_acls, ignore_public_acls, block_public_policy and restrict_public_buckets on the bucket.
package cspm.aws.s3.s3_01

import rego.v1

flags := ["block_public_acls", "ignore_public_acls",
          "block_public_policy", "restrict_public_buckets"]

fields := [sprintf("public_access_block.%s", [f]) | some f in flags]

declared_private := object.get(object.get(input, "context", {}), "declared_private", false)

states := object.get(input, "field_states", {})

pab := object.get(object.get(object.get(input, "resource", {}), "attributes", {}),
                  "public_access_block", {})

unknown_flags := [f | some f in flags;
    object.get(states, sprintf("public_access_block.%s", [f]), "UNKNOWN") != "KNOWN"]

missing := [f | some f in flags; object.get(pab, f, false) != true]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if {
    declared_private != true
}

result := {"status": "UNKNOWN", "reason_code": "FIELDS_UNAVAILABLE",
           "fields": [sprintf("public_access_block.%s", [f]) | some f in unknown_flags]} if {
    declared_private == true
    count(unknown_flags) > 0
}

result := {"status": "FAIL", "reason_code": "PUBLIC_ACCESS_NOT_BLOCKED",
           "evidence": {"missing_flags": missing}} if {
    declared_private == true
    count(unknown_flags) == 0
    count(missing) > 0
}

result := {"status": "PASS", "reason_code": "ALL_FLAGS_ENABLED"} if {
    declared_private == true
    count(unknown_flags) == 0
    count(missing) == 0
}
