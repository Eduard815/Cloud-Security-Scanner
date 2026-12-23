# Edge cases of the Kubernetes rules that the four contract fixtures do not reach:
# documented API defaults, container settings overriding pod settings, init containers.
package cspm.kubernetes.k8s_test

import rego.v1

import data.cspm.kubernetes.network.k8s_07
import data.cspm.kubernetes.rbac.k8s_09
import data.cspm.kubernetes.workload.k8s_02
import data.cspm.kubernetes.workload.k8s_03
import data.cspm.kubernetes.rbac.k8s_08
import data.cspm.kubernetes.workload.k8s_04
import data.cspm.kubernetes.workload.k8s_06

states := {"containers": "KNOWN", "pod_security": "KNOWN", "host_network": "KNOWN", "host_pid": "KNOWN", "host_ipc": "KNOWN"}

wl(containers, pod) := {
	"context": {"system_namespace": false},
	"field_states": states,
	"resource": {"attributes": {"containers": containers, "pod_security": pod}},
}

nopod := {"run_as_non_root": null, "run_as_user": null}

test_escalation_unset_is_allowed_and_marked_defaulted if {
	r := k8s_02.result with input as wl([{"name": "app", "allow_privilege_escalation": null}], nopod)
	r.status == "FAIL"
	r.evidence.defaulted == true
}

test_privileged_container_escalates_even_when_disabled if {
	r := k8s_02.result with input as wl([{"name": "app", "privileged": true, "allow_privilege_escalation": false}], nopod)
	r.status == "FAIL"
	r.evidence.defaulted == false
}

test_container_user_zero_overrides_pod_non_root if {
	r := k8s_03.result with input as wl([{"name": "app", "run_as_user": 0, "run_as_non_root": null}], {"run_as_non_root": null, "run_as_user": 1000})
	r.status == "FAIL"
}

test_pod_user_applies_to_containers if {
	r := k8s_03.result with input as wl([{"name": "app", "run_as_user": null, "run_as_non_root": null}], {"run_as_non_root": null, "run_as_user": 1000})
	r.status == "PASS"
}

test_container_non_root_false_overrides_pod_true if {
	r := k8s_03.result with input as wl([{"name": "app", "run_as_non_root": false, "run_as_user": null}], {"run_as_non_root": true, "run_as_user": null})
	r.status == "FAIL"
}

test_init_containers_need_limits if {
	r := k8s_04.result with input as wl([
		{"name": "init", "init": true, "limits_cpu": false, "limits_memory": true},
		{"name": "app", "init": false, "limits_cpu": true, "limits_memory": true},
	], nopod)
	r.status == "FAIL"
	r.evidence.without_cpu_limit == ["init"]
}

test_ephemeral_containers_cannot_set_limits if {
	r := k8s_04.result with input as wl([
		{"name": "app", "limits_cpu": true, "limits_memory": true},
		{"name": "debug", "ephemeral": true, "limits_cpu": false, "limits_memory": false},
	], nopod)
	r.status == "PASS"
}

test_ephemeral_container_counts_for_escalation if {
	r := k8s_02.result with input as wl([
		{"name": "app", "allow_privilege_escalation": false},
		{"name": "debug", "ephemeral": true, "allow_privilege_escalation": null},
	], nopod)
	r.status == "FAIL"
	r.evidence.containers == ["debug"]
}

windows_pod := object.union(wl([{"name": "iis", "allow_privilege_escalation": null, "capabilities_add": ["NET_ADMIN"]}], nopod), {
	"field_states": object.union(states, {"os": "KNOWN"}),
	"resource": {"attributes": {"containers": [{"name": "iis", "allow_privilege_escalation": null, "capabilities_add": ["NET_ADMIN"]}], "pod_security": nopod, "os": "windows"}},
})

test_windows_pods_are_not_applicable_to_linux_settings if {
	k8s_02.result.status == "NOT_APPLICABLE" with input as windows_pod
	k8s_06.result.status == "NOT_APPLICABLE" with input as windows_pod
}

test_net_raw_and_setpcap_are_dangerous if {
	k8s_06.result.status == "FAIL" with input as wl([{"name": "a", "capabilities_add": ["NET_RAW"]}], nopod)
	k8s_06.result.status == "FAIL" with input as wl([{"name": "a", "capabilities_add": ["SETPCAP"]}], nopod)
}

test_wildcard_role_in_kube_system_is_evaluated if {
	r := k8s_08.result with input as {
		"context": {"system_namespace": true},
		"field_states": {"rules": "KNOWN", "builtin": "KNOWN"},
		"resource": {"attributes": {"rules": [{"resources": ["*"], "verbs": ["*"]}], "builtin": false}},
	}
	r.status == "FAIL"
}

svc(attrs) := {
	"context": {"approved_ingress_cidrs": ["10.0.0.0/8"], "system_namespace": false},
	"field_states": {"service_type": "KNOWN", "load_balancer_source_ranges": "KNOWN", "external_ips": "KNOWN"},
	"resource": {"attributes": attrs},
}

test_load_balancer_without_ranges_is_exposed if {
	r := k8s_07.result with input as svc({"service_type": "LoadBalancer", "load_balancer_source_ranges": [], "external_ips": []})
	r.status == "FAIL"
	r.evidence.exposure == ["LOAD_BALANCER_UNRESTRICTED"]
}

test_load_balancer_with_unapproved_range_is_exposed if {
	r := k8s_07.result with input as svc({"service_type": "LoadBalancer", "load_balancer_source_ranges": ["10.1.0.0/16", "0.0.0.0/0"], "external_ips": []})
	r.status == "FAIL"
	r.evidence.exposure == ["LOAD_BALANCER_UNAPPROVED_RANGE"]
}

test_cluster_ip_with_external_ips_is_exposed if {
	r := k8s_07.result with input as svc({"service_type": "ClusterIP", "load_balancer_source_ranges": [], "external_ips": ["203.0.113.10"]})
	r.status == "FAIL"
}

binding(subjects) := {
	"context": {"approved_admin_subjects": ["Group:system:masters", "ServiceAccount:ops/break-glass"]},
	"field_states": {"role_ref": "KNOWN", "subjects": "KNOWN", "builtin": "KNOWN"},
	"resource": {"attributes": {"role_ref": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": subjects, "builtin": false}},
}

test_approved_service_account_may_hold_cluster_admin if {
	r := k8s_09.result with input as binding([{"kind": "ServiceAccount", "name": "break-glass", "namespace": "ops"}])
	r.status == "PASS"
}

test_same_name_in_other_namespace_is_not_approved if {
	r := k8s_09.result with input as binding([{"kind": "ServiceAccount", "name": "break-glass", "namespace": "default"}])
	r.status == "FAIL"
	r.evidence.subjects == ["ServiceAccount:default/break-glass"]
}
