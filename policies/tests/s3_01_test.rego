# Annex A2 tests for S3-01, kept verbatim in intent.
package cspm.aws.s3.s3_01_test

import rego.v1

import data.cspm.aws.s3.s3_01 as p

known := {"public_access_block.block_public_acls": "KNOWN",
          "public_access_block.ignore_public_acls": "KNOWN",
          "public_access_block.block_public_policy": "KNOWN",
          "public_access_block.restrict_public_buckets": "KNOWN"}

test_fail_when_one_flag_is_off if {
    p.result.status == "FAIL" with input as {
        "context": {"declared_private": true}, "field_states": known,
        "resource": {"attributes": {"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true,
            "block_public_policy": false, "restrict_public_buckets": true}}}
    }
}

test_pass_when_all_flags_on if {
    p.result.status == "PASS" with input as {
        "context": {"declared_private": true}, "field_states": known,
        "resource": {"attributes": {"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true,
            "block_public_policy": true, "restrict_public_buckets": true}}}
    }
}

test_unknown_when_fields_are_missing if {
    p.result.status == "UNKNOWN" with input as {
        "context": {"declared_private": true}, "field_states": {},
        "resource": {"attributes": {}}
    }
}

test_unknown_is_not_pass_when_a_flag_is_redacted if {
    p.result.status == "UNKNOWN" with input as {
        "context": {"declared_private": true},
        "field_states": object.union(known, {"public_access_block.block_public_policy": "REDACTED"}),
        "resource": {"attributes": {"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true, "restrict_public_buckets": true}}}
    }
}

test_not_applicable_for_public_bucket if {
    p.result.status == "NOT_APPLICABLE" with input as {"context": {"declared_private": false}}
}
