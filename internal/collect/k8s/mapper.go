// Package k8s is the read-only Kubernetes collector (E1, ADR-0010). One mapper
// turns typed API objects into canonical records; it serves both the live
// collector (client-go, list/get only) and the YAML manifest importer, so the
// same object yields the same record whichever way it was read.
//
// The mapper copies only allow-listed fields. Environment variables, command
// lines, volumes' contents, annotations other than the cspm.io/* intent keys and
// the last-applied-configuration annotation are never copied.
package k8s

import (
	"fmt"
	"sort"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"cloud-security-scanner/internal/domain"
)

// Provider is the canonical provider name of Kubernetes records.
const Provider = "kubernetes"

// Canonical types (internal/normalize/schema.go).
const (
	TypeWorkload       = "k8s.workload"
	TypeService        = "k8s.service"
	TypeServiceAccount = "k8s.service_account"
	TypeRole           = "k8s.role"
	TypeRoleBinding    = "k8s.role_binding"
	TypeNetworkPolicy  = "k8s.network_policy"
	TypeNamespace      = "k8s.namespace"
	TypeIngress        = "k8s.ingress"
)

// Global is the region of cluster-scoped objects.
const Global = "global"

// Mapper builds records for one cluster (or one manifest set).
type Mapper struct {
	Cluster    string    // scope id: kube context name, or the manifest workspace
	Collector  string    // "kubernetes" (live) or "manifests"
	ObservedAt time.Time // when the objects were read
	// Manifest is true for YAML input: fields that only a controller fills in
	// (rules of an aggregated ClusterRole) are UNKNOWN instead of empty.
	Manifest bool
}

// Key returns the canonical key of an object.
func (m Mapper) Key(namespace, typ, kind, name string) string {
	return domain.ResourceKey(Provider, m.Cluster, regionOf(namespace), typ, kind+"/"+name)
}

func regionOf(ns string) string {
	if ns == "" {
		return Global
	}
	return ns
}

func (m Mapper) record(namespace, typ, kind, name, op string, data map[string]any) domain.RawRecord {
	display := name
	if namespace != "" {
		display = namespace + "/" + name
	}
	return domain.RawRecord{
		Provider: Provider, ScopeID: m.Cluster, Region: regionOf(namespace), Type: typ,
		NativeID: kind + "/" + name, Name: display, Data: data,
		Collector: m.Collector, Operation: op, ObservedAt: m.ObservedAt.UTC(),
	}
}

// IntentTags keeps the owner label and the cspm.io/* intent keys (labels or
// annotations; an annotation wins). Everything else is dropped.
func IntentTags(meta metav1.ObjectMeta) map[string]string {
	out := map[string]string{}
	pick := func(src map[string]string) {
		if v, ok := src["owner"]; ok {
			out["owner"] = v
		}
		for _, k := range []string{"visibility", "criticality", "classification"} {
			if v, ok := src["cspm.io/"+k]; ok {
				out["cspm:"+k] = v
			}
		}
	}
	pick(meta.Labels)
	pick(meta.Annotations)
	return out
}

// ---- workloads ------------------------------------------------------------------

// Deployment maps a Deployment.
func (m Mapper) Deployment(o *appsv1.Deployment) domain.RawRecord {
	return m.workload("Deployment", o.ObjectMeta, &o.Spec.Template.Spec, o.Spec.Template.Labels, "apps/v1:deployments")
}

// StatefulSet maps a StatefulSet.
func (m Mapper) StatefulSet(o *appsv1.StatefulSet) domain.RawRecord {
	return m.workload("StatefulSet", o.ObjectMeta, &o.Spec.Template.Spec, o.Spec.Template.Labels, "apps/v1:statefulsets")
}

// DaemonSet maps a DaemonSet.
func (m Mapper) DaemonSet(o *appsv1.DaemonSet) domain.RawRecord {
	return m.workload("DaemonSet", o.ObjectMeta, &o.Spec.Template.Spec, o.Spec.Template.Labels, "apps/v1:daemonsets")
}

// ReplicaSet maps a ReplicaSet (only ones without a controller are collected).
func (m Mapper) ReplicaSet(o *appsv1.ReplicaSet) domain.RawRecord {
	return m.workload("ReplicaSet", o.ObjectMeta, &o.Spec.Template.Spec, o.Spec.Template.Labels, "apps/v1:replicasets")
}

// Job maps a Job.
func (m Mapper) Job(o *batchv1.Job) domain.RawRecord {
	return m.workload("Job", o.ObjectMeta, &o.Spec.Template.Spec, o.Spec.Template.Labels, "batch/v1:jobs")
}

// CronJob maps a CronJob (its job template's pod template).
func (m Mapper) CronJob(o *batchv1.CronJob) domain.RawRecord {
	t := &o.Spec.JobTemplate.Spec.Template
	return m.workload("CronJob", o.ObjectMeta, &t.Spec, t.Labels, "batch/v1:cronjobs")
}

// Pod maps a Pod (only bare pods: controller-owned pods are covered by their controller).
func (m Mapper) Pod(o *corev1.Pod) domain.RawRecord {
	return m.workload("Pod", o.ObjectMeta, &o.Spec, o.Labels, "v1:pods")
}

func (m Mapper) workload(kind string, meta metav1.ObjectMeta, spec *corev1.PodSpec, podLabels map[string]string, op string) domain.RawRecord {
	ns := namespaceOf(meta)
	sa := spec.ServiceAccountName
	if sa == "" {
		sa = "default" // the ServiceAccount admission controller assigns "default" to pods without one
	}
	containers := make([]any, 0, len(spec.InitContainers)+len(spec.Containers)+len(spec.EphemeralContainers))
	for i := range spec.InitContainers {
		containers = append(containers, container(&spec.InitContainers[i], "init"))
	}
	for i := range spec.Containers {
		containers = append(containers, container(&spec.Containers[i], "app"))
	}
	for i := range spec.EphemeralContainers {
		c := corev1.Container(spec.EphemeralContainers[i].EphemeralContainerCommon) // same fields; debug containers added to running pods
		containers = append(containers, container(&c, "ephemeral"))
	}
	pod := map[string]any{"run_as_non_root": nil, "run_as_user": nil, "seccomp_profile": nil}
	if sc := spec.SecurityContext; sc != nil {
		pod["run_as_non_root"] = optBool(sc.RunAsNonRoot)
		pod["run_as_user"] = optInt(sc.RunAsUser)
		pod["seccomp_profile"] = seccomp(sc.SeccompProfile)
	}
	hostPaths := []any{}
	for _, v := range spec.Volumes {
		if v.HostPath != nil {
			hostPaths = append(hostPaths, v.HostPath.Path)
		}
	}
	labels := map[string]string{}
	for k, v := range podLabels {
		labels[k] = v
	}
	data := map[string]any{
		"kind": kind, "namespace": ns, "service_account": sa,
		"host_network": spec.HostNetwork, "host_pid": spec.HostPID, "host_ipc": spec.HostIPC,
		"pod_security": pod, "containers": containers, "pod_labels": labels, "os": podOS(spec), "host_path_volumes": hostPaths,
		"links": map[string]any{"service_account": m.Key(ns, TypeServiceAccount, "ServiceAccount", sa)},
		"tags":  IntentTags(meta),
	}
	return m.record(ns, TypeWorkload, kind, meta.Name, op, data)
}

// podOS is "windows" when the pod declares it (spec.os.name, the kubernetes.io/os
// node selector, or Windows security options), "linux" when spec.os.name says so,
// and "" when nothing is declared.
func podOS(spec *corev1.PodSpec) string {
	if spec.OS != nil && spec.OS.Name != "" {
		return strings.ToLower(string(spec.OS.Name))
	}
	if os := strings.ToLower(spec.NodeSelector["kubernetes.io/os"]); os != "" {
		return os
	}
	if sc := spec.SecurityContext; sc != nil && sc.WindowsOptions != nil {
		return "windows"
	}
	for i := range spec.Containers {
		if sc := spec.Containers[i].SecurityContext; sc != nil && sc.WindowsOptions != nil {
			return "windows"
		}
	}
	return ""
}

// container keeps the security-relevant settings. A nil pointer stays null: the
// rules apply the documented API default and report that they did. role is
// "app", "init" or "ephemeral".
func container(c *corev1.Container, role string) map[string]any {
	ports := make([]any, 0, len(c.Ports))
	hostPorts := []any{}
	for _, p := range c.Ports {
		if p.HostPort != 0 {
			hostPorts = append(hostPorts, int(p.HostPort))
		}
		proto := string(p.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		ports = append(ports, map[string]any{"name": p.Name, "port": int(p.ContainerPort), "protocol": proto})
	}
	out := map[string]any{
		"name": c.Name, "image": c.Image, "init": role == "init", "ephemeral": role == "ephemeral", "ports": ports,
		"host_ports": hostPorts, "seccomp_profile": nil,
		"privileged": nil, "allow_privilege_escalation": nil, "run_as_non_root": nil, "run_as_user": nil,
		"read_only_root_filesystem": nil, "capabilities_add": []any{}, "capabilities_drop": []any{},
		"limits_cpu": hasLimit(c, corev1.ResourceCPU), "limits_memory": hasLimit(c, corev1.ResourceMemory),
	}
	if sc := c.SecurityContext; sc != nil {
		out["privileged"] = optBool(sc.Privileged)
		out["allow_privilege_escalation"] = optBool(sc.AllowPrivilegeEscalation)
		out["run_as_non_root"] = optBool(sc.RunAsNonRoot)
		out["run_as_user"] = optInt(sc.RunAsUser)
		out["read_only_root_filesystem"] = optBool(sc.ReadOnlyRootFilesystem)
		out["seccomp_profile"] = seccomp(sc.SeccompProfile)
		if caps := sc.Capabilities; caps != nil {
			out["capabilities_add"] = capNames(caps.Add)
			out["capabilities_drop"] = capNames(caps.Drop)
		}
	}
	return out
}

func hasLimit(c *corev1.Container, r corev1.ResourceName) bool {
	q, ok := c.Resources.Limits[r]
	return ok && !q.IsZero()
}

func capNames(cs []corev1.Capability) []any {
	out := make([]any, 0, len(cs))
	for _, c := range cs {
		out = append(out, strings.ToUpper(strings.TrimPrefix(strings.ToUpper(string(c)), "CAP_")))
	}
	return out
}

func optBool(p *bool) any {
	if p == nil {
		return nil
	}
	return *p
}

func optInt(p *int64) any {
	if p == nil {
		return nil
	}
	return int(*p)
}

func namespaceOf(meta metav1.ObjectMeta) string {
	if meta.Namespace == "" {
		return "default" // a namespaced object without metadata.namespace lands in "default"
	}
	return meta.Namespace
}

// ---- services and identities -------------------------------------------------------

// Service maps a Service.
func (m Mapper) Service(o *corev1.Service) domain.RawRecord {
	ns := namespaceOf(o.ObjectMeta)
	typ := string(o.Spec.Type)
	if typ == "" {
		typ = string(corev1.ServiceTypeClusterIP) // API default
	}
	sel := map[string]string{}
	for k, v := range o.Spec.Selector {
		sel[k] = v
	}
	ports := make([]any, 0, len(o.Spec.Ports))
	for _, p := range o.Spec.Ports {
		proto := string(p.Protocol)
		if proto == "" {
			proto = "TCP"
		}
		target := p.TargetPort.String()
		named := p.TargetPort.Type == intstr.String
		if target == "0" || target == "" {
			target, named = fmt.Sprint(p.Port), false // API default: the service port
		}
		ports = append(ports, map[string]any{"name": p.Name, "port": int(p.Port), "node_port": int(p.NodePort), "protocol": proto,
			"target_port": target, "target_port_named": named})
	}
	data := map[string]any{
		"namespace": ns, "service_type": typ, "selector": sel, "ports": ports,
		"load_balancer_source_ranges": strs(o.Spec.LoadBalancerSourceRanges), "external_ips": strs(o.Spec.ExternalIPs),
		"tags": IntentTags(o.ObjectMeta),
	}
	return m.record(ns, TypeService, "Service", o.Name, "v1:services", data)
}

// ServiceAccount maps a ServiceAccount (never its secrets or tokens).
func (m Mapper) ServiceAccount(o *corev1.ServiceAccount) domain.RawRecord {
	ns := namespaceOf(o.ObjectMeta)
	data := map[string]any{"namespace": ns, "tags": IntentTags(o.ObjectMeta)}
	rec := m.record(ns, TypeServiceAccount, "ServiceAccount", o.Name, "v1:serviceaccounts", data)
	if o.AutomountServiceAccountToken != nil {
		data["automount_token"] = *o.AutomountServiceAccountToken
	} else {
		data["automount_token"] = true // documented default: tokens are mounted unless disabled
		rec.Derived = append(rec.Derived, "automount_token")
	}
	return rec
}

// ---- RBAC ---------------------------------------------------------------------------

func policyRules(rs []rbacv1.PolicyRule) []any {
	out := make([]any, 0, len(rs))
	for _, r := range rs {
		out = append(out, map[string]any{
			"api_groups": strs(r.APIGroups), "resources": strs(r.Resources), "verbs": strs(r.Verbs),
			"resource_names": strs(r.ResourceNames), "non_resource_urls": strs(r.NonResourceURLs),
		})
	}
	return out
}

func builtin(meta metav1.ObjectMeta) bool {
	return meta.Labels["kubernetes.io/bootstrapping"] == "rbac-defaults"
}

// Role maps a namespaced Role.
func (m Mapper) Role(o *rbacv1.Role) domain.RawRecord {
	ns := namespaceOf(o.ObjectMeta)
	data := map[string]any{"kind": "Role", "namespace": ns, "rules": policyRules(o.Rules), "aggregated": false,
		"builtin": builtin(o.ObjectMeta), "tags": IntentTags(o.ObjectMeta)}
	return m.record(ns, TypeRole, "Role", o.Name, "rbac/v1:roles", data)
}

// ClusterRole maps a ClusterRole. In a manifest, the rules of an aggregated
// ClusterRole are filled in later by a controller: they are UNKNOWN, not empty.
func (m Mapper) ClusterRole(o *rbacv1.ClusterRole) domain.RawRecord {
	aggregated := o.AggregationRule != nil && len(o.AggregationRule.ClusterRoleSelectors) > 0
	data := map[string]any{"kind": "ClusterRole", "namespace": "", "rules": policyRules(o.Rules), "aggregated": aggregated,
		"builtin": builtin(o.ObjectMeta), "tags": IntentTags(o.ObjectMeta)}
	rec := m.record("", TypeRole, "ClusterRole", o.Name, "rbac/v1:clusterroles", data)
	if aggregated && m.Manifest {
		delete(data, "rules")
		rec.Unknown = append(rec.Unknown, "rules")
	}
	return rec
}

func (m Mapper) binding(kind, ns string, meta metav1.ObjectMeta, ref rbacv1.RoleRef, subjects []rbacv1.Subject, op string) domain.RawRecord {
	subs := make([]any, 0, len(subjects))
	var saKeys []string
	for _, s := range subjects {
		sns := s.Namespace
		if s.Kind == rbacv1.ServiceAccountKind {
			if sns == "" {
				sns = ns
			}
			saKeys = append(saKeys, m.Key(sns, TypeServiceAccount, "ServiceAccount", s.Name))
		}
		subs = append(subs, map[string]any{"kind": s.Kind, "name": s.Name, "namespace": sns})
	}
	sort.Strings(saKeys)
	roleNS := ""
	if ref.Kind == "Role" {
		roleNS = ns
	}
	data := map[string]any{
		"kind": kind, "namespace": ns, "role_ref": map[string]any{"kind": ref.Kind, "name": ref.Name},
		"subjects": subs, "builtin": builtin(meta),
		"links": map[string]any{"role": m.Key(roleNS, TypeRole, ref.Kind, ref.Name), "service_accounts": strs(saKeys)},
		"tags":  IntentTags(meta),
	}
	return m.record(ns, TypeRoleBinding, kind, meta.Name, op, data)
}

// RoleBinding maps a RoleBinding.
func (m Mapper) RoleBinding(o *rbacv1.RoleBinding) domain.RawRecord {
	return m.binding("RoleBinding", namespaceOf(o.ObjectMeta), o.ObjectMeta, o.RoleRef, o.Subjects, "rbac/v1:rolebindings")
}

// ClusterRoleBinding maps a ClusterRoleBinding.
func (m Mapper) ClusterRoleBinding(o *rbacv1.ClusterRoleBinding) domain.RawRecord {
	return m.binding("ClusterRoleBinding", "", o.ObjectMeta, o.RoleRef, o.Subjects, "rbac/v1:clusterrolebindings")
}

// ---- network policies and namespaces ----------------------------------------------------

// PolicyTypes returns the effective policy types: the explicit list, or the API
// default (Ingress always; Egress when egress rules are present).
func PolicyTypes(o *networkingv1.NetworkPolicy) []string {
	var out []string
	for _, t := range o.Spec.PolicyTypes {
		out = append(out, string(t))
	}
	if len(out) == 0 {
		out = []string{"Ingress"}
		if len(o.Spec.Egress) > 0 {
			out = append(out, "Egress")
		}
	}
	sort.Strings(out)
	return out
}

func selectsAll(o *networkingv1.NetworkPolicy) bool {
	s := o.Spec.PodSelector
	return len(s.MatchLabels) == 0 && len(s.MatchExpressions) == 0
}

// seccomp returns the profile type, or nil when not set.
func seccomp(p *corev1.SeccompProfile) any {
	if p == nil {
		return nil
	}
	return string(p.Type)
}

// Ingress maps an Ingress: its hosts and whether a TLS section covers them.
func (m Mapper) Ingress(o *networkingv1.Ingress) domain.RawRecord {
	ns := namespaceOf(o.ObjectMeta)
	hosts := []any{}
	for _, r := range o.Spec.Rules {
		hosts = append(hosts, r.Host)
	}
	tlsHosts := []any{}
	for _, t := range o.Spec.TLS {
		for _, h := range t.Hosts {
			tlsHosts = append(tlsHosts, h)
		}
	}
	data := map[string]any{"namespace": ns, "hosts": hosts, "tls_sections": len(o.Spec.TLS), "tls_hosts": tlsHosts, "tags": IntentTags(o.ObjectMeta)}
	return m.record(ns, TypeIngress, "Ingress", o.Name, "networking/v1:ingresses", data)
}

// NetworkPolicy maps a NetworkPolicy.
func (m Mapper) NetworkPolicy(o *networkingv1.NetworkPolicy) domain.RawRecord {
	ns := namespaceOf(o.ObjectMeta)
	data := map[string]any{"namespace": ns, "selects_all_pods": selectsAll(o), "policy_types": strs(PolicyTypes(o)),
		"ingress_rules": len(o.Spec.Ingress), "egress_rules": len(o.Spec.Egress), "tags": IntentTags(o.ObjectMeta)}
	return m.record(ns, TypeNetworkPolicy, "NetworkPolicy", o.Name, "networking/v1:networkpolicies", data)
}

// Namespace maps a namespace with a summary of its network policies. When the
// policy inventory of the namespace is incomplete, the summary is UNKNOWN.
// meta is nil for a namespace only referenced by objects of a manifest set.
func (m Mapper) Namespace(name string, meta *metav1.ObjectMeta, policies []networkingv1.NetworkPolicy, policiesKnown bool) domain.RawRecord {
	data := map[string]any{"name": name}
	rec := m.record("", TypeNamespace, "Namespace", name, "v1:namespaces", data)
	if meta != nil {
		data["tags"] = IntentTags(*meta)
		data["pod_security_enforce"] = meta.Labels["pod-security.kubernetes.io/enforce"]
	} else {
		rec.Unknown = append(rec.Unknown, "tags", "pod_security_enforce")
	}
	if policiesKnown {
		sum := make([]any, 0, len(policies))
		for i := range policies {
			p := &policies[i]
			sum = append(sum, map[string]any{"name": p.Name, "selects_all_pods": selectsAll(p),
				"policy_types": strs(PolicyTypes(p)), "ingress_rules": len(p.Spec.Ingress), "egress_rules": len(p.Spec.Egress)})
		}
		data["network_policies"] = sum
	} else {
		rec.Unknown = append(rec.Unknown, "network_policies")
	}
	return rec
}

func strs(v []string) []any {
	out := make([]any, 0, len(v))
	for _, s := range v {
		out = append(out, s)
	}
	return out
}
