# METADATA
# title: CF-01 CloudFront impune HTTPS vizitatorilor
# description: No cache behavior of the distribution allows plain HTTP (viewer_protocol_policy allow-all).
# custom:
#   policy_id: CF-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.cloudfront.distribution]
#   recommendation: Set viewer_protocol_policy to redirect-to-https or https-only.
package cspm.aws.cloudfront.cf_01

import data.cspm.lib
import rego.v1

fields := ["viewer_protocol_policies"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "HTTP_ALLOWED_FOR_VIEWERS"} if {
	lib.all_known(fields)
	"allow-all" in lib.value("viewer_protocol_policies")
}

result := {"status": "PASS", "reason_code": "HTTPS_FOR_VIEWERS"} if {
	lib.all_known(fields)
	not "allow-all" in lib.value("viewer_protocol_policies")
}
