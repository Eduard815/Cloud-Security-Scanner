# METADATA
# title: K8S-07 Serviciu expus in afara clusterului fara declaratie
# description: A Service not declared public is not exposed outside the cluster - no NodePort, no external IPs, and a LoadBalancer only for approved source ranges.
# custom:
#   policy_id: K8S-07
#   version: 1
#   severity: high
#   level: E1
#   applicable_types: [k8s.service]
#   recommendation: Use ClusterIP behind an ingress, restrict loadBalancerSourceRanges to approved CIDRs, or declare the service public with the annotation cspm.io/visibility.
package cspm.kubernetes.network.k8s_07

import data.cspm.lib
import data.cspm.k8s
import rego.v1

fields := ["service_type", "load_balancer_source_ranges", "external_ips"]

approved := object.get(lib.ctx, "approved_ingress_cidrs", [])

range_approved(cidr) if {
	some a in approved
	net.cidr_contains(a, cidr)
}

reasons contains "NODE_PORT" if lib.value("service_type") == "NodePort"

reasons contains "LOAD_BALANCER_UNRESTRICTED" if {
	lib.value("service_type") == "LoadBalancer"
	count(lib.value("load_balancer_source_ranges")) == 0
}

reasons contains "LOAD_BALANCER_UNAPPROVED_RANGE" if {
	lib.value("service_type") == "LoadBalancer"
	some r in lib.value("load_balancer_source_ranges")
	not range_approved(r)
}

reasons contains "EXTERNAL_IPS" if count(lib.value("external_ips")) > 0

applies if {
	not lib.ctx_bool("declared_public")
	not k8s.system_namespace
}

default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}

result := {"status": "NOT_APPLICABLE", "reason_code": "DECLARED_PUBLIC_OR_SYSTEM"} if not applies

result := lib.unknown_result(fields) if {
	applies
	not lib.all_known(fields)
}

result := {"status": "FAIL", "reason_code": "SERVICE_EXPOSED", "evidence": {"service_type": lib.value("service_type"), "exposure": sort([r | some r in reasons])}} if {
	applies
	lib.all_known(fields)
	count(reasons) > 0
}

result := {"status": "PASS", "reason_code": "SERVICE_NOT_EXPOSED"} if {
	applies
	lib.all_known(fields)
	count(reasons) == 0
}
