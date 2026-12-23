# METADATA
# title: EC2-03 Volum EBS criptat
# description: EBS volumes (including root and attached block devices) are encrypted.
# custom:
#   policy_id: EC2-03
#   version: 1
#   severity: medium
#   level: M
#   applicable_types: [aws.ec2.volume]
#   recommendation: Create the volume with encryption enabled (or enable EBS encryption by default for the account).
package cspm.aws.ec2.ec2_03

import data.cspm.lib
import rego.v1

fields := ["encrypted"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "VOLUME_NOT_ENCRYPTED", "evidence": {"encrypted": false}} if {
	lib.all_known(fields)
	lib.value("encrypted") == false
}

result := {"status": "PASS", "reason_code": "VOLUME_ENCRYPTED"} if {
	lib.all_known(fields)
	lib.value("encrypted") == true
}
