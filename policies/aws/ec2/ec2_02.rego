# METADATA
# title: EC2-02 IMDSv2 obligatoriu
# description: The instance metadata service requires session tokens (HttpTokens = required), or is disabled.
# custom:
#   policy_id: EC2-02
#   version: 1
#   severity: high
#   level: M
#   applicable_types: [aws.ec2.instance]
#   recommendation: Set metadata_options http_tokens = "required".
package cspm.aws.ec2.ec2_02

import data.cspm.lib
import rego.v1

fields := ["metadata_options.http_endpoint", "metadata_options.http_tokens"]

endpoint_disabled if {
	lib.known("metadata_options.http_endpoint")
	lib.value("metadata_options.http_endpoint") == "disabled"
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "PASS", "reason_code": "IMDS_DISABLED"} if endpoint_disabled

result := lib.unknown_result(fields) if {
	not endpoint_disabled
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "IMDSV1_ALLOWED", "evidence": {"http_tokens": lib.value("metadata_options.http_tokens")}} if {
	not endpoint_disabled
	lib.all_known(fields)
	lib.value("metadata_options.http_tokens") != "required"
}

result := {"status": "PASS", "reason_code": "IMDSV2_REQUIRED"} if {
	not endpoint_disabled
	lib.all_known(fields)
	lib.value("metadata_options.http_tokens") == "required"
}
