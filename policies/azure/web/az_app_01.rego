# METADATA
# title: AZ-APP-01 App Service accepta doar HTTPS
# description: The App Service app redirects HTTP to HTTPS (httpsOnly).
# custom:
#   policy_id: AZ-APP-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [azure.web.site]
#   recommendation: Set https_only = true.
package cspm.azure.web.az_app_01

import data.cspm.lib
import rego.v1

fields := ["https_only"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "HTTP_ALLOWED", "evidence": {"https_only": false}} if {
	lib.all_known(fields)
	lib.value("https_only") == false
}

result := {"status": "PASS", "reason_code": "HTTPS_ONLY"} if {
	lib.all_known(fields)
	lib.value("https_only") == true
}
