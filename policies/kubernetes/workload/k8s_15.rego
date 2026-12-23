# METADATA
# title: K8S-15 Imagini cu versiune fixa
# description: Every container image names a digest or a tag other than latest; an image without a tag resolves to latest.
# custom:
#   policy_id: K8S-15
#   version: 1
#   severity: low
#   level: C1
#   applicable_types: [k8s.workload]
#   recommendation: Reference images by digest (image@sha256:...) or by a fixed version tag.
package cspm.kubernetes.workload.k8s_15

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["containers"]

bad := [c.image | some c in k8s.containers; not k8s.pinned(c.image)]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "IMAGE_NOT_PINNED", "evidence": {"images": bad}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) > 0
}

result := {"status": "PASS", "reason_code": "IMAGES_PINNED"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	count(bad) == 0
}
