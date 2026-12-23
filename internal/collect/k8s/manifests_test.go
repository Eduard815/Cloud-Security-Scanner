// Unit tests of the manifest importer on files in testdata (no cluster).
package k8s

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

var at = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func loadTestdata(t *testing.T) *Manifests {
	t.Helper()
	m, err := LoadManifestDir("testdata/manifests", "test/ws", at, DefaultManifestLimits)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func byKey(t *testing.T, recs []domain.RawRecord) map[string]domain.Resource {
	t.Helper()
	n := normalize.New()
	out := map[string]domain.Resource{}
	for _, r := range recs {
		res, _, err := n.Normalize(r)
		if err != nil {
			t.Fatalf("normalize %s: %v", r.NativeID, err)
		}
		out[res.Type+" "+res.Region+" "+res.NativeID] = res
	}
	return out
}

func TestManifestsNeverCarrySecretsEnvOrArgs(t *testing.T) {
	m := loadTestdata(t)
	b, _ := json.Marshal(m.Records)
	for _, planted := range []string{"SECRET_VALUE", "CONFIGMAP_VALUE", "ENV_VALUE", "ARG_VALUE", "LAST_APPLIED"} {
		if strings.Contains(string(b), planted) {
			t.Errorf("%s leaked into the records", planted)
		}
	}
}

func TestManifestsCoverage(t *testing.T) {
	m := loadTestdata(t)
	want := map[string]domain.CoverageStatus{
		"manifests:test/ws": domain.CoverageComplete, "manifests:parse": domain.CoverageError,
		"manifests:Secret": domain.CoverageSkipped, "manifests:ConfigMap": domain.CoverageSkipped,
		"manifests:ServiceMonitor": domain.CoverageUnsupported,
	}
	got := map[string]domain.CoverageStatus{}
	for _, e := range m.Coverage {
		got[e.Collector] = e.Status
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("coverage %s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
	if m.Files != 4 || len(m.Hash) != 64 {
		t.Errorf("files %d hash %q", m.Files, m.Hash)
	}
}

func TestManifestsMapping(t *testing.T) {
	res := byKey(t, loadTestdata(t).Records)

	web, ok := res["k8s.workload shop Deployment/web"]
	if !ok {
		t.Fatalf("deployment missing; have %v", keys(res))
	}
	cs := web.Attributes["containers"].([]any)
	if len(cs) != 2 {
		t.Fatalf("want init + app containers, got %d", len(cs))
	}
	initC, app := cs[0].(map[string]any), cs[1].(map[string]any)
	if initC["init"] != true || initC["privileged"] != nil || initC["limits_cpu"] != false {
		t.Errorf("init container: %v", initC)
	}
	if app["privileged"] != true || app["limits_cpu"] != true || app["limits_memory"] != false || app["allow_privilege_escalation"] != nil {
		t.Errorf("app container: %v", app)
	}
	if caps := app["capabilities_add"].([]any); len(caps) != 2 || caps[0] != "SYS_ADMIN" || caps[1] != "NET_RAW" {
		t.Errorf("capabilities normalized: %v", caps)
	}
	if web.Attributes["host_pid"] != true || web.Attributes["service_account"] != "web" {
		t.Errorf("pod fields: %v", web.Attributes)
	}
	if pod := web.Attributes["pod_security"].(map[string]any); pod["run_as_user"] != 1000 || pod["run_as_non_root"] != nil {
		t.Errorf("pod security: %v", pod)
	}
	if web.Tags["owner"] != "team-shop" {
		t.Errorf("tags: %v", web.Tags)
	}

	if cj, ok := res["k8s.workload default CronJob/report"]; !ok || cj.FieldStates["containers"] != domain.FieldKnown {
		t.Errorf("cronjob without namespace should land in default: %v", keys(res))
	}
	ns := res["k8s.namespace global Namespace/shop"]
	if ns.Tags["cspm:criticality"] != "critical" || ns.Attributes["pod_security_enforce"] != "baseline" {
		t.Errorf("namespace intent: %v %v", ns.Tags, ns.Attributes)
	}
	if pols := ns.Attributes["network_policies"].([]any); len(pols) != 1 || pols[0].(map[string]any)["selects_all_pods"] != false {
		t.Errorf("namespace policies: %v", pols)
	}
	if def := res["k8s.namespace global Namespace/default"]; def.FieldStates["tags"] != domain.FieldUnknown || def.FieldStates["network_policies"] != domain.FieldKnown {
		t.Errorf("referenced-only namespace: %v", def.FieldStates)
	}
	if agg := res["k8s.role global ClusterRole/monitoring"]; agg.FieldStates["rules"] != domain.FieldUnknown || agg.Attributes["aggregated"] != true {
		t.Errorf("aggregated ClusterRole in a manifest must have UNKNOWN rules: %v", agg.FieldStates)
	}
	crb := res["k8s.role_binding global ClusterRoleBinding/ci-admin"]
	links := crb.Attributes["links"].(map[string]any)
	if links["role"] != "kubernetes:test/ws:global:k8s.role:ClusterRole/cluster-admin" ||
		links["service_accounts"].([]string)[0] != "kubernetes:test/ws:build:k8s.service_account:ServiceAccount/ci" {
		t.Errorf("binding links: %v", links)
	}
	rb := res["k8s.role_binding shop RoleBinding/web-reader"]
	if rb.Attributes["links"].(map[string]any)["role"] != "kubernetes:test/ws:shop:k8s.role:Role/reader" {
		t.Errorf("rolebinding to a Role resolves in its namespace: %v", rb.Attributes["links"])
	}
	if sa := res["k8s.service_account shop ServiceAccount/web"]; sa.Attributes["automount_token"] != false || len(sa.Derived) != 0 {
		t.Errorf("explicit automount must not be derived: %v %v", sa.Attributes, sa.Derived)
	}
	if svc := res["k8s.service shop Service/web"]; svc.Attributes["service_type"] != "NodePort" {
		t.Errorf("service: %v", svc.Attributes)
	}
}

func TestManifestLimits(t *testing.T) {
	_, err := LoadManifests([]File{{Name: "a.yaml", Data: []byte("kind: Namespace\napiVersion: v1\nmetadata: {name: a}\n---\nkind: Namespace\napiVersion: v1\nmetadata: {name: b}\n")}},
		"w", at, ManifestLimits{MaxFiles: 10, MaxFileBytes: 1 << 20, MaxTotal: 1 << 20, MaxDocuments: 1})
	if err == nil {
		t.Fatal("document limit not enforced")
	}
}

func keys(m map[string]domain.Resource) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
