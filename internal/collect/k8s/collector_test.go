// Unit tests of the live collector on client-go's fake clientset (an in-memory
// object tracker, not a cluster). The live test against kind is collector_live_test.go.
package k8s

import (
	"context"
	"encoding/json"
	"sort"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"cloud-security-scanner/internal/domain"
)

type sliceSink struct{ recs []domain.RawRecord }

func (s *sliceSink) Put(_ context.Context, b []domain.RawRecord) error {
	s.recs = append(s.recs, b...)
	return nil
}

func objects() []runtime.Object {
	ctrl := true
	return []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Labels: map[string]string{"owner": "team"}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "pay"}},
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"}, Spec: appsv1.DeploymentSpec{
			Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "x",
				Env: []corev1.EnvVar{{Name: "TOKEN", Value: "ENV_SECRET_VALUE"}}}}}}}},
		// A ReplicaSet owned by the Deployment and its pod: covered by the Deployment, not collected twice.
		&appsv1.ReplicaSet{ObjectMeta: metav1.ObjectMeta{Name: "web-1", Namespace: "shop",
			OwnerReferences: []metav1.OwnerReference{{Kind: "Deployment", Name: "web", Controller: &ctrl}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "web-1-abc", Namespace: "shop",
			OwnerReferences: []metav1.OwnerReference{{Kind: "ReplicaSet", Name: "web-1", Controller: &ctrl}}}},
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "debug", Namespace: "shop"}, Spec: corev1.PodSpec{HostNetwork: true,
			Containers: []corev1.Container{{Name: "sh", Image: "busybox"}}}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: "shop"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer}},
		&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default", Namespace: "shop"}},
		&networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "deny", Namespace: "shop"},
			Spec: networkingv1.NetworkPolicySpec{PolicyTypes: []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "shop"}, StringData: map[string]string{"p": "SECRET_VALUE"}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "admin-ish"}, Rules: []rbacv1.PolicyRule{{Verbs: []string{"*"}, Resources: []string{"*"}, APIGroups: []string{"*"}}}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "ci"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "ci", Namespace: "build"}}},
		// Outside the allowed namespaces: never read.
		&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "other", Namespace: "kube-system"}},
	}
}

func TestCollectorReadsOnlyAllowListedResources(t *testing.T) {
	cs := fake.NewClientset(objects()...)
	sink := &sliceSink{}
	if _, err := New(cs).Collect(context.Background(), Scope{Context: "kind-lab", Namespaces: []string{"shop", "pay"}}, sink); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, r := range Resources {
		allowed[r] = true
	}
	for _, a := range cs.Actions() {
		res := a.GetResource().Resource
		if g := a.GetResource().Group; g != "" {
			res += "." + g
		}
		if !allowed[a.GetVerb()+" "+res] {
			t.Errorf("request outside the allow list: %s %s", a.GetVerb(), res)
		}
		if a.GetSubresource() != "" || res == "secrets" || res == "configmaps" {
			t.Errorf("forbidden request: %s %s/%s", a.GetVerb(), res, a.GetSubresource())
		}
		if ns := a.GetNamespace(); ns != "" && ns != "shop" && ns != "pay" {
			t.Errorf("namespace outside the scope: %s", ns)
		}
	}
	var names []string
	for _, r := range sink.recs {
		names = append(names, r.Region+"/"+r.Type+"/"+r.NativeID)
		if b := strings.Join([]string{r.Name, r.NativeID}, " "); strings.Contains(b, "other") {
			t.Errorf("object outside the scope collected: %s", b)
		}
	}
	b, _ := json.Marshal(sink.recs)
	if strings.Contains(string(b), "SECRET_VALUE") {
		t.Error("an environment value or a Secret reached the records")
	}
	sort.Strings(names)
	want := []string{
		"global/k8s.namespace/Namespace/pay", "global/k8s.namespace/Namespace/shop",
		"global/k8s.role/ClusterRole/admin-ish", "global/k8s.role_binding/ClusterRoleBinding/ci",
		"shop/k8s.network_policy/NetworkPolicy/deny", "shop/k8s.service/Service/web",
		"shop/k8s.service_account/ServiceAccount/default", "shop/k8s.workload/Deployment/web", "shop/k8s.workload/Pod/debug",
	}
	if strings.Join(names, "\n") != strings.Join(want, "\n") {
		t.Errorf("records:\n%s\nwant:\n%s", strings.Join(names, "\n"), strings.Join(want, "\n"))
	}
}

func TestForbiddenIsDeniedNotAbsent(t *testing.T) {
	cs := fake.NewClientset(objects()...)
	cs.PrependReactor("list", "networkpolicies", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "pay" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "networking.k8s.io", Resource: "networkpolicies"}, "", nil)
		}
		return false, nil, nil
	})
	cs.PrependReactor("list", "pods", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "shop" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "pods"}, "", nil)
		}
		return false, nil, nil
	})
	sink := &sliceSink{}
	cov, err := New(cs).Collect(context.Background(), Scope{Context: "kind-lab", Namespaces: []string{"shop", "pay", "gone"}}, sink)
	if err != nil {
		t.Fatal(err)
	}
	status := map[string]domain.CoverageEntry{}
	for _, e := range cov {
		status[e.Collector+"/"+e.Region] = e
	}
	if e := status["k8s.network_policy/pay"]; e.Status != domain.CoverageDenied || e.ErrorCode != "Forbidden" {
		t.Errorf("denied list must be DENIED: %+v", e)
	}
	if e := status["k8s.workload/shop"]; e.Status != domain.CoveragePartial {
		t.Errorf("one denied workload kind among several must be PARTIAL: %+v", e)
	}
	if e := status["k8s.namespace/gone"]; e.Status != domain.CoverageSkipped {
		t.Errorf("missing namespace must be SKIPPED: %+v", e)
	}
	for _, r := range sink.recs {
		if r.Type == TypeNamespace && r.NativeID == "Namespace/pay" {
			found := false
			for _, u := range r.Unknown {
				found = found || u == "network_policies"
			}
			if !found {
				t.Errorf("namespace with denied policy list must have UNKNOWN network_policies: %+v", r.Unknown)
			}
		}
	}
}

func TestScopeValidation(t *testing.T) {
	bad := []Scope{
		{Context: "", Namespaces: []string{"a"}},
		{Context: "kind-lab", Namespaces: nil},
		{Context: "kind-lab", Namespaces: []string{"Bad_NS"}},
		{Context: "kind-lab", Namespaces: []string{"a", "a"}},
		{Context: "x\ny", Namespaces: []string{"a"}},
	}
	for _, s := range bad {
		if s.Validate() == nil {
			t.Errorf("scope accepted: %+v", s)
		}
	}
	if err := (Scope{Context: "kind-cspm-lab", Namespaces: []string{"shop"}}).Validate(); err != nil {
		t.Error(err)
	}
}
