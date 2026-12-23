# METADATA
# title: IAM-05 Metadatele versiunii implicite disponibile
# description: For customer-managed policies observed live, the default version id and document could be read. Not applicable to Terraform plans and AWS-managed policies.
# custom:
#   policy_id: IAM-05
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.iam.policy]
#   recommendation: Grant iam:GetPolicy and iam:GetPolicyVersion to the scanner role and re-scan.
package cspm.aws.iam.iam_05

import data.cspm.lib
import rego.v1

fields := ["default_version_id", "document"]

aws_managed if {
	lib.known("aws_managed")
	lib.value("aws_managed") == true
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "TERRAFORM_SOURCE"} if lib.terraform_source

result := {"status": "NOT_APPLICABLE", "reason_code": "AWS_MANAGED_POLICY"} if {
	not lib.terraform_source
	aws_managed
}

result := {"status": "UNKNOWN", "reason_code": "FIELDS_UNAVAILABLE", "fields": ["aws_managed"]} if {
	not lib.terraform_source
	not lib.known("aws_managed")
}

result := {"status": "FAIL", "reason_code": "DEFAULT_VERSION_METADATA_UNAVAILABLE", "evidence": {"fields": lib.unknown(fields)}} if {
	not lib.terraform_source
	lib.known("aws_managed")
	not aws_managed
	not lib.all_known(fields)
}

result := {"status": "PASS", "reason_code": "DEFAULT_VERSION_METADATA_AVAILABLE"} if {
	not lib.terraform_source
	lib.known("aws_managed")
	not aws_managed
	lib.all_known(fields)
}
