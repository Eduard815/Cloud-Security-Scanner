# METADATA
# title: K8S-16 Ingress cu TLS
# description: The Ingress terminates TLS for its hosts (a tls section that lists every rule host).
# custom:
#   policy_id: K8S-16
#   version: 1
#   severity: medium
#   level: C1
#   applicable_types: [k8s.ingress]
#   recommendation: Add a tls section with a certificate secret for every host.
package cspm.kubernetes.network.k8s_16

import data.cspm.k8s
import data.cspm.lib
import rego.v1

fields := ["hosts", "tls_sections", "tls_hosts"]

# A rule without host matches every host: only a TLS section without hosts covers it.
uncovered := [h | some h in lib.value("hosts"); h != ""; not h in lib.value("tls_hosts")]

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "SYSTEM_NAMESPACE"} if k8s.system_namespace

result := lib.unknown_result(fields) if {
	not k8s.system_namespace
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "NO_TLS", "evidence": {"hosts": lib.value("hosts")}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	lib.value("tls_sections") == 0
}

result := {"status": "FAIL", "reason_code": "HOSTS_WITHOUT_TLS", "evidence": {"hosts": uncovered}} if {
	not k8s.system_namespace
	lib.all_known(fields)
	lib.value("tls_sections") > 0
	count(uncovered) > 0
}

result := {"status": "PASS", "reason_code": "TLS_FOR_ALL_HOSTS"} if {
	not k8s.system_namespace
	lib.all_known(fields)
	lib.value("tls_sections") > 0
	count(uncovered) == 0
}
