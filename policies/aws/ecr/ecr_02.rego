# METADATA
# title: ECR-02 Taguri de imagine imutabile in ECR
# description: Image tags cannot be overwritten (IMMUTABLE or IMMUTABLE_WITH_EXCLUSION).
# custom:
#   policy_id: ECR-02
#   version: 1
#   severity: low
#   level: C1
#   applicable_types: [aws.ecr.repository]
#   recommendation: Set image_tag_mutability = IMMUTABLE.
package cspm.aws.ecr.ecr_02

import data.cspm.lib
import rego.v1

fields := ["image_tag_mutability"]

immutable := {"IMMUTABLE", "IMMUTABLE_WITH_EXCLUSION"}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "TAGS_MUTABLE", "evidence": {"image_tag_mutability": lib.value("image_tag_mutability")}} if {
	lib.all_known(fields)
	not lib.value("image_tag_mutability") in immutable
}

result := {"status": "PASS", "reason_code": "TAGS_IMMUTABLE"} if {
	lib.all_known(fields)
	lib.value("image_tag_mutability") in immutable
}
