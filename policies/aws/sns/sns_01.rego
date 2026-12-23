# METADATA
# title: SNS-01 Topic SNS criptat cu KMS
# description: The topic is encrypted at rest with a KMS key (SNS has no default encryption).
# custom:
#   policy_id: SNS-01
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.sns.topic]
#   recommendation: Set kms_master_key_id.
package cspm.aws.sns.sns_01

import data.cspm.lib
import rego.v1

fields := ["kms_master_key_id"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "TOPIC_NOT_ENCRYPTED", "evidence": {"kms_master_key_id": ""}} if {
	lib.all_known(fields)
	lib.value("kms_master_key_id") == ""
}

result := {"status": "PASS", "reason_code": "TOPIC_ENCRYPTED"} if {
	lib.all_known(fields)
	lib.value("kms_master_key_id") != ""
}
