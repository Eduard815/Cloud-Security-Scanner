# METADATA
# title: SQS-02 Coada SQS criptata in repaus
# description: The queue is encrypted at rest with SSE-SQS or a KMS key.
# custom:
#   policy_id: SQS-02
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [aws.sqs.queue]
#   recommendation: Keep sqs_managed_sse_enabled = true or set kms_master_key_id.
package cspm.aws.sqs.sqs_02

import data.cspm.lib
import rego.v1

fields := ["sse_sqs_enabled", "kms_master_key_id"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "QUEUE_NOT_ENCRYPTED", "evidence": {"sse_sqs_enabled": false, "kms_master_key_id": ""}} if {
	lib.all_known(fields)
	lib.value("sse_sqs_enabled") == false
	lib.value("kms_master_key_id") == ""
}

result := {"status": "PASS", "reason_code": "QUEUE_ENCRYPTED"} if {
	lib.all_known(fields)
	not encrypted_none
}

encrypted_none if {
	lib.value("sse_sqs_enabled") == false
	lib.value("kms_master_key_id") == ""
}
