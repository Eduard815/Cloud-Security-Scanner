# METADATA
# title: EKS-02 Secretele Kubernetes criptate cu o cheie KMS a clientului
# description: A customer-managed KMS key encrypts the Kubernetes secrets (CIS EKS 5.3.1). EKS encrypts all API data with an AWS-owned key by default; this rule asks for a key the owner controls (rotation, access, revocation).
# custom:
#   policy_id: EKS-02
#   version: 1
#   severity: low
#   level: C1
#   applicable_types: [aws.eks.cluster]
#   recommendation: Add an encryption_config whose provider names a customer-managed KMS key.
package cspm.aws.eks.eks_02

import data.cspm.lib
import rego.v1

fields := ["secrets_encryption"]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := lib.unknown_result(fields) if not lib.all_known(fields)

result := {"status": "FAIL", "reason_code": "NO_CUSTOMER_MANAGED_KEY", "evidence": {"secrets_encryption": false}} if {
	lib.all_known(fields)
	lib.value("secrets_encryption") == false
}

result := {"status": "PASS", "reason_code": "CUSTOMER_MANAGED_KEY"} if {
	lib.all_known(fields)
	lib.value("secrets_encryption") == true
}
