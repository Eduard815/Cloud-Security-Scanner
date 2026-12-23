# METADATA
# title: EC2-08 Criptare EBS implicita in regiune
# description: EBS encryption by default is enabled in the region (CIS AWS 2.2.1).
# custom:
#   policy_id: EC2-08
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.ec2.account_settings]
#   recommendation: Enable EBS encryption by default in every region in use.
package cspm.aws.ec2.ec2_08

import data.cspm.lib
import rego.v1

fields := ["ebs_encryption_by_default"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "EBS_DEFAULT_ENCRYPTION_DISABLED", "evidence": {"ebs_encryption_by_default": false}} if {
	lib.all_known(fields)
	lib.value("ebs_encryption_by_default") == false
}

result := {"status": "PASS", "reason_code": "EBS_DEFAULT_ENCRYPTION_ENABLED"} if {
	lib.all_known(fields)
	lib.value("ebs_encryption_by_default") == true
}
