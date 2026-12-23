# METADATA
# title: K8S-09 cluster-admin doar pentru subiecti aprobati
# description: A binding to the cluster-admin ClusterRole names only subjects approved by the baseline. Built-in bindings are not applicable.
# custom:
#   policy_id: K8S-09
#   version: 1
#   severity: critical
#   level: E1
#   applicable_types: [k8s.role_binding]
#   recommendation: Bind a narrower role, or add the subject to kubernetes_admin_subjects in the baseline after review.
package cspm.kubernetes.rbac.k8s_09

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["role_ref", "subjects", "builtin"]

approved := {s | some s in object.get(lib.ctx, "approved_admin_subjects", [])}

subject_id(s) := sprintf("ServiceAccount:%s/%s", [object.get(s, "namespace", ""), s.name]) if s.kind == "ServiceAccount"

subject_id(s) := sprintf("%s:%s", [s.kind, s.name]) if s.kind != "ServiceAccount"

unapproved := [id | some s in lib.value("subjects"); id := subject_id(s); not id in approved]

cluster_admin if {
	ref := lib.value("role_ref")
	ref.kind == "ClusterRole"
	ref.name == "cluster-admin"
}

skip if {
	lib.known("role_ref")
	not cluster_admin
}

skip if {
	lib.known("builtin")
	lib.value("builtin") == true
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_CLUSTER_ADMIN_OR_BUILTIN"} if skip

result := lib.unknown_result(fields) if {
	not skip
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "CLUSTER_ADMIN_UNAPPROVED_SUBJECT", "evidence": {"subjects": unapproved}} if {
	not skip
	lib.all_known(fields)
	count(unapproved) > 0
}

result := {"status": "PASS", "reason_code": "CLUSTER_ADMIN_APPROVED_SUBJECTS"} if {
	not skip
	lib.all_known(fields)
	count(unapproved) == 0
}
