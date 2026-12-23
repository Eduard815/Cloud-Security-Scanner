package k8s

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// Scope is what the operator authorized: one kube context and an allow list of namespaces.
type Scope struct {
	Context    string   `json:"context"`
	Namespaces []string `json:"namespaces"`
}

var (
	dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	contextName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/-]{0,126}$`)
)

// Validate checks the scope shape.
func (s Scope) Validate() error {
	if !contextName.MatchString(s.Context) {
		return redact.NewSafe("SCOPE_INVALID_CONTEXT", "context must be a kubeconfig context name", false, nil)
	}
	if len(s.Namespaces) == 0 || len(s.Namespaces) > 50 {
		return redact.NewSafe("SCOPE_INVALID_NAMESPACES", "between 1 and 50 namespaces are required", false, nil)
	}
	seen := map[string]bool{}
	for _, n := range s.Namespaces {
		if !dns1123Label.MatchString(n) || seen[n] {
			return redact.NewSafe("SCOPE_INVALID_NAMESPACES", "namespaces must be distinct DNS-1123 labels", false, nil)
		}
		seen[n] = true
	}
	return nil
}

// Resources is the complete list of what the live collector requests, with the
// verb it uses. Secrets, ConfigMaps, pods/log, pods/exec, pods/attach,
// pods/portforward and proxies are never requested (tested in collector_test.go).
var Resources = []string{
	"get namespaces",
	"list pods", "list deployments.apps", "list statefulsets.apps", "list daemonsets.apps", "list replicasets.apps",
	"list jobs.batch", "list cronjobs.batch", "list services", "list serviceaccounts",
	"list roles.rbac.authorization.k8s.io", "list rolebindings.rbac.authorization.k8s.io",
	"list networkpolicies.networking.k8s.io", "list ingresses.networking.k8s.io",
	"list clusterroles.rbac.authorization.k8s.io", "list clusterrolebindings.rbac.authorization.k8s.io",
}

// Sink receives records.
type Sink interface {
	Put(ctx context.Context, batch []domain.RawRecord) error
}

// Collector reads one cluster through a client-go interface.
type Collector struct {
	Client   kubernetes.Interface
	PageSize int64
	Now      func() time.Time
}

// New returns a collector.
func New(c kubernetes.Interface) *Collector {
	return &Collector{Client: c, PageSize: 250, Now: time.Now}
}

// tracker aggregates the list calls behind one coverage entry (collector type, namespace).
type tracker struct {
	entries map[string]*entryState
}

type entryState struct {
	e                 domain.CoverageEntry
	failed, forbidden int
	notFound          bool
	firstCode         string
	details           []string
}

func (t *tracker) entry(collector, region string) *domain.CoverageEntry {
	return &t.state(collector, region).e
}

func (t *tracker) state(collector, region string) *entryState {
	k := collector + "|" + region
	st, ok := t.entries[k]
	if !ok {
		st = &entryState{e: domain.CoverageEntry{Collector: collector, Region: region}}
		t.entries[k] = st
	}
	return st
}

// fail records a failed call. Forbidden is DENIED (never "absent"); a missing
// namespace is SKIPPED; anything else is an ERROR.
func (t *tracker) fail(collector, region, what string, err error) {
	st := t.state(collector, region)
	code := "API_ERROR"
	switch {
	case apierrors.IsForbidden(err):
		code = "Forbidden"
		st.forbidden++
	case apierrors.IsUnauthorized(err):
		code = "Unauthorized"
	case apierrors.IsNotFound(err):
		code = "NotFound"
		st.notFound = true
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		code = "Timeout"
	}
	st.failed++
	if st.firstCode == "" {
		st.firstCode = code
	}
	st.details = append(st.details, what+": "+code)
}

func (t *tracker) coverage() domain.Coverage {
	out := make(domain.Coverage, 0, len(t.entries))
	for _, st := range t.entries {
		e := st.e
		switch {
		case st.notFound && e.Pages == 0:
			e.Status, e.ErrorCode, e.Detail = domain.CoverageSkipped, "NotFound", "namespace not found"
		case st.failed == 0:
			e.Status = domain.CoverageComplete
		case e.Pages == 0 && st.forbidden == st.failed:
			e.Status, e.ErrorCode = domain.CoverageDenied, "Forbidden"
		case e.Pages == 0:
			e.Status, e.ErrorCode = domain.CoverageError, st.firstCode
		default:
			e.Status, e.ErrorCode = domain.CoveragePartial, st.firstCode
		}
		if e.Detail == "" && len(st.details) > 0 {
			e.Detail = redact.Truncate(strings.Join(st.details, "; "), 500)
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Collector != out[j].Collector {
			return out[i].Collector < out[j].Collector
		}
		return out[i].Region < out[j].Region
	})
	return out
}

// Collect reads the allowed namespaces and the cluster-scoped RBAC objects.
// Partial reads are reported in coverage; they never turn into "absent".
func (c *Collector) Collect(ctx context.Context, s Scope, sink Sink) (domain.Coverage, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	m := Mapper{Cluster: s.Context, Collector: "kubernetes", ObservedAt: c.Now()}
	t := &tracker{entries: map[string]*entryState{}}
	var recs []domain.RawRecord
	put := func(collector, region string, r domain.RawRecord) {
		recs = append(recs, r)
		e := t.entry(collector, region)
		e.Count++
	}
	opts := func(cont string) metav1.ListOptions { return metav1.ListOptions{Limit: c.PageSize, Continue: cont} }

	for _, ns := range s.Namespaces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		nsObj, err := c.Client.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
		if err != nil {
			t.fail(TypeNamespace, ns, "get namespace", err)
			if apierrors.IsNotFound(err) {
				continue
			}
			nsObj = nil
		} else {
			t.entry(TypeNamespace, ns).Pages++
		}
		t.entry(TypeWorkload, ns)
		c.workloads(ctx, ns, m, t, put, opts)

		for cont := ""; ; {
			l, err := c.Client.CoreV1().Services(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeService, ns, "list services", err)
				break
			}
			t.entry(TypeService, ns).Pages++
			for i := range l.Items {
				put(TypeService, ns, m.Service(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		for cont := ""; ; {
			l, err := c.Client.CoreV1().ServiceAccounts(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeServiceAccount, ns, "list serviceaccounts", err)
				break
			}
			t.entry(TypeServiceAccount, ns).Pages++
			for i := range l.Items {
				put(TypeServiceAccount, ns, m.ServiceAccount(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		for cont := ""; ; {
			l, err := c.Client.RbacV1().Roles(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeRole, ns, "list roles", err)
				break
			}
			t.entry(TypeRole, ns).Pages++
			for i := range l.Items {
				put(TypeRole, ns, m.Role(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		for cont := ""; ; {
			l, err := c.Client.RbacV1().RoleBindings(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeRoleBinding, ns, "list rolebindings", err)
				break
			}
			t.entry(TypeRoleBinding, ns).Pages++
			for i := range l.Items {
				put(TypeRoleBinding, ns, m.RoleBinding(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		var policies []networkingv1.NetworkPolicy
		policiesKnown := true
		for cont := ""; ; {
			l, err := c.Client.NetworkingV1().NetworkPolicies(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeNetworkPolicy, ns, "list networkpolicies", err)
				policiesKnown = false
				break
			}
			t.entry(TypeNetworkPolicy, ns).Pages++
			for i := range l.Items {
				policies = append(policies, l.Items[i])
				put(TypeNetworkPolicy, ns, m.NetworkPolicy(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		for cont := ""; ; {
			l, err := c.Client.NetworkingV1().Ingresses(ns).List(ctx, opts(cont))
			if err != nil {
				t.fail(TypeIngress, ns, "list ingresses", err)
				break
			}
			t.entry(TypeIngress, ns).Pages++
			for i := range l.Items {
				put(TypeIngress, ns, m.Ingress(&l.Items[i]))
			}
			if cont = l.Continue; cont == "" {
				break
			}
		}
		var meta *metav1.ObjectMeta
		if nsObj != nil {
			meta = &nsObj.ObjectMeta
		}
		put(TypeNamespace, ns, m.Namespace(ns, meta, policies, policiesKnown))
	}

	for cont := ""; ; {
		l, err := c.Client.RbacV1().ClusterRoles().List(ctx, opts(cont))
		if err != nil {
			t.fail(TypeRole, Global, "list clusterroles", err)
			break
		}
		t.entry(TypeRole, Global).Pages++
		for i := range l.Items {
			put(TypeRole, Global, m.ClusterRole(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.RbacV1().ClusterRoleBindings().List(ctx, opts(cont))
		if err != nil {
			t.fail(TypeRoleBinding, Global, "list clusterrolebindings", err)
			break
		}
		t.entry(TypeRoleBinding, Global).Pages++
		for i := range l.Items {
			put(TypeRoleBinding, Global, m.ClusterRoleBinding(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := sink.Put(ctx, recs); err != nil {
		return nil, fmt.Errorf("store records: %w", err)
	}
	return t.coverage(), nil
}

// workloads lists every workload kind of a namespace. Objects owned by a
// controller (pods of a ReplicaSet, ReplicaSets of a Deployment, Jobs of a
// CronJob) are skipped: their owner carries the same pod template.
func (c *Collector) workloads(ctx context.Context, ns string, m Mapper, t *tracker, put func(string, string, domain.RawRecord), opts func(string) metav1.ListOptions) {
	w := TypeWorkload
	for cont := ""; ; {
		l, err := c.Client.AppsV1().Deployments(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list deployments", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			put(w, ns, m.Deployment(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.AppsV1().StatefulSets(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list statefulsets", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			put(w, ns, m.StatefulSet(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.AppsV1().DaemonSets(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list daemonsets", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			put(w, ns, m.DaemonSet(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.AppsV1().ReplicaSets(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list replicasets", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			if metav1.GetControllerOf(&l.Items[i]) == nil {
				put(w, ns, m.ReplicaSet(&l.Items[i]))
			}
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.BatchV1().Jobs(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list jobs", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			if metav1.GetControllerOf(&l.Items[i]) == nil {
				put(w, ns, m.Job(&l.Items[i]))
			}
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.BatchV1().CronJobs(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list cronjobs", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			put(w, ns, m.CronJob(&l.Items[i]))
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
	for cont := ""; ; {
		l, err := c.Client.CoreV1().Pods(ns).List(ctx, opts(cont))
		if err != nil {
			t.fail(w, ns, "list pods", err)
			break
		}
		t.entry(w, ns).Pages++
		for i := range l.Items {
			if metav1.GetControllerOf(&l.Items[i]) == nil {
				put(w, ns, m.Pod(&l.Items[i]))
			}
		}
		if cont = l.Continue; cont == "" {
			break
		}
	}
}
