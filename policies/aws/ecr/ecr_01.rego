# METADATA
# title: ECR-01 Scanare imagini ECR la push
# description: The repository scans images on push (basic scanning setting of the repository).
# custom:
#   policy_id: ECR-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.ecr.repository]
#   recommendation: Set image_scanning_configuration { scan_on_push = true }.
package cspm.aws.ecr.ecr_01

import data.cspm.lib
import rego.v1

fields := ["scan_on_push"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "SCAN_ON_PUSH_DISABLED", "evidence": {"scan_on_push": false}} if {
	lib.all_known(fields)
	lib.value("scan_on_push") == false
}

result := {"status": "PASS", "reason_code": "SCAN_ON_PUSH_ENABLED"} if {
	lib.all_known(fields)
	lib.value("scan_on_push") == true
}
