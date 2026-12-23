//go:build live

// Live test of the Kubernetes collector against the local kind lab (E1):
//
//	python scripts/kind_lab.py up
//	CSPM_LIVE_KUBECONFIG=.tools/kube/cspm-scanner.kubeconfig go test -tags live -run Kubernetes ./tests/integration/
//
// It authenticates as the lab's cspm-scanner ServiceAccount (list/get only) and
// never writes to the cluster.
package integration

import (
	"context"
	"os"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	k8scol "cloud-security-scanner/internal/collect/k8s"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

func TestLiveKubernetesReadOnlyCollection(t *testing.T) {
	kc := os.Getenv("CSPM_LIVE_KUBECONFIG")
	if kc == "" {
		t.Skip("CSPM_LIVE_KUBECONFIG not set: run scripts/kind_lab.py up first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client, err := k8scol.NewClient(kc, "cspm-scanner@cspm-lab", "cspm-live-test")
	if err != nil {
		t.Fatal(err)
	}

	// The identity is least-privilege: what the collector never asks for is also refused.
	if _, err := client.CoreV1().Secrets("default").List(ctx, metav1.ListOptions{Limit: 1}); !apierrors.IsForbidden(err) {
		t.Fatalf("listing Secrets must be Forbidden for the scanner identity, got %v", err)
	}
	if _, err := client.CoreV1().ConfigMaps("default").List(ctx, metav1.ListOptions{Limit: 1}); !apierrors.IsForbidden(err) {
		t.Fatalf("listing ConfigMaps must be Forbidden, got %v", err)
	}
	if _, err := client.AppsV1().Deployments("cspm-system").List(ctx, metav1.ListOptions{Limit: 1}); !apierrors.IsForbidden(err) {
		t.Fatalf("a namespace outside the RoleBindings must be Forbidden, got %v", err)
	}

	sink := &recSink{}
	ns := []string{"default", "secure-middleware", "big-monolith", "kube-system"}
	cov, err := k8scol.New(client).Collect(ctx, k8scol.Scope{Context: "cspm-scanner@cspm-lab", Namespaces: ns}, sink)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range cov {
		t.Logf("coverage %-20s %-18s %-9s pages=%d items=%d %s", e.Collector, e.Region, e.Status, e.Pages, e.Count, e.ErrorCode)
		if e.Status != domain.CoverageComplete {
			t.Errorf("%s/%s not complete with the lab identity: %s %s", e.Collector, e.Region, e.Status, e.Detail)
		}
	}
	n := normalize.New()
	seen := map[string]bool{}
	for _, r := range sink.recs {
		res, _, err := n.Normalize(r)
		if err != nil {
			t.Fatalf("record %s does not normalize: %v", r.NativeID, err)
		}
		seen[res.Region+"/"+res.NativeID] = true
	}
	for _, want := range []string{"default/Deployment/system-monitor-deployment", "big-monolith/Role/secret-reader",
		"global/ClusterRoleBinding/superadmin", "default/Service/internal-proxy-info-app-service", "global/Namespace/big-monolith"} {
		if !seen[want] {
			t.Errorf("lab object not collected: %s", want)
		}
	}
}

// A namespace the identity has no RoleBinding in is reported DENIED, never "empty".
func TestLiveKubernetesForbiddenNamespaceIsDenied(t *testing.T) {
	kc := os.Getenv("CSPM_LIVE_KUBECONFIG")
	if kc == "" {
		t.Skip("CSPM_LIVE_KUBECONFIG not set: run scripts/kind_lab.py up first")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	client, err := k8scol.NewClient(kc, "cspm-scanner@cspm-lab", "cspm-live-test")
	if err != nil {
		t.Fatal(err)
	}
	sink := &recSink{}
	cov, err := k8scol.New(client).Collect(ctx, k8scol.Scope{Context: "cspm-scanner@cspm-lab", Namespaces: []string{"cspm-system"}}, sink)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range cov {
		if e.Region == "cspm-system" && e.Collector != k8scol.TypeNamespace && e.Status != domain.CoverageDenied {
			t.Errorf("%s in cspm-system: %s, want DENIED", e.Collector, e.Status)
		}
	}
	for _, r := range sink.recs {
		if r.Type == k8scol.TypeNamespace && r.NativeID == "Namespace/cspm-system" {
			ok := false
			for _, u := range r.Unknown {
				ok = ok || u == "network_policies"
			}
			if !ok {
				t.Error("network policies of a denied namespace must be UNKNOWN")
			}
		}
	}
}

type recSink struct{ recs []domain.RawRecord }

func (s *recSink) Put(_ context.Context, b []domain.RawRecord) error {
	s.recs = append(s.recs, b...)
	return nil
}
