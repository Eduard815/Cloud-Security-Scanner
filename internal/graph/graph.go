// Package graph builds the relation graph of a finalized snapshot. It is a
// projection, not a source of permissions: every relation carries the state of
// its evidence (OBSERVED, INFERRED, UNKNOWN) and an evidence reference.
package graph

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
	"cloud-security-scanner/internal/redact"
)

// Node kinds (SPEC §9).
const (
	KindResource           = "Resource"
	KindIdentity           = "Identity"
	KindNetworkControl     = "NetworkControl"
	KindPolicy             = "Policy"
	KindFinding            = "Finding"
	KindDataClassification = "DataClassification"
	KindExternalExposure   = "ExternalExposure"
)

// Relation kinds. The first four are the only ones potential paths may use.
const (
	RelExposedTo    = "EXPOSED_TO"
	RelRunsAs       = "RUNS_AS"
	RelMayAssume    = "MAY_ASSUME"
	RelPolicyGrants = "POLICY_GRANTS"
	RelProtectedBy  = "PROTECTED_BY"
	RelInSubnet     = "IN_SUBNET"
	RelHasProfile   = "HAS_INSTANCE_PROFILE"
	RelAttaches     = "ATTACHES_POLICY"
	RelClassifiedAs = "CLASSIFIED_AS"
	RelHasFinding   = "HAS_FINDING"
	RelBoundTo      = "BOUND_TO" // Kubernetes: a service account bound to a Role/ClusterRole
)

// PathKinds are the relation types allowed on a potential path.
var PathKinds = []string{RelExposedTo, RelRunsAs, RelMayAssume, RelPolicyGrants}

// IsPathKind reports whether k may appear on a potential path.
func IsPathKind(k string) bool {
	for _, x := range PathKinds {
		if x == k {
			return true
		}
	}
	return false
}

// ExternalKey is the virtual ExternalExposure node of a snapshot.
const ExternalKey = "external"

// Node of the graph. Names are sanitized.
type Node struct {
	Key            string `json:"key"`
	Kind           string `json:"kind"`
	Type           string `json:"type"`
	Name           string `json:"name"`
	Classification string `json:"classification,omitempty"`
}

// Graph is an immutable projection of one snapshot.
type Graph struct {
	SnapshotID string            `json:"snapshot_id"`
	Nodes      map[string]*Node  `json:"nodes"`
	Relations  []domain.Relation `json:"relations"`
	Notes      []string          `json:"notes,omitempty"`
	out        map[string][]int
	in         map[string][]int
}

// Classifier returns declarations for a resource (sensitive data, etc.).
type Classifier func(domain.Resource) (sensitive bool)

// DataActions are read actions on data stores used for POLICY_GRANTS.
var DataActions = map[string][]string{
	"aws.s3.bucket":    {"s3:GetObject"},
	"aws.rds.instance": {"rds-db:connect"},
}

// Options carry owner-supplied context for deriving relations.
type Options struct {
	// SCPs and RCPs supplied by the account owner, one entry per organization level
	// (root, OUs, account); nil when not supplied.
	SCPs, RCPs [][]iampolicy.Statement
}

// Build derives nodes and relations from normalized resources.
func Build(snapshotID string, resources []domain.Resource, sensitive Classifier, at time.Time) *Graph {
	return BuildWith(snapshotID, resources, sensitive, at, Options{})
}

// BuildWith is Build with owner-supplied context.
func BuildWith(snapshotID string, resources []domain.Resource, sensitive Classifier, at time.Time, opts Options) *Graph {
	g := &Graph{SnapshotID: snapshotID, Nodes: map[string]*Node{}}
	g.Nodes[ExternalKey] = &Node{Key: ExternalKey, Kind: KindExternalExposure, Type: "virtual", Name: "Internet / external principals"}
	idx := newIndex(resources)
	for i := range resources {
		r := &resources[i]
		n := &Node{Key: r.Key, Kind: kindOf(r.Type), Type: r.Type, Name: redact.Name(r.Name)}
		if sensitive != nil && sensitive(*r) {
			n.Classification = "sensitive"
		}
		g.Nodes[r.Key] = n
	}
	b := builder{g: g, idx: idx, at: at.UTC(), opts: opts}
	for i := range resources {
		r := &resources[i]
		switch r.Type {
		case "aws.ec2.instance":
			b.instance(r)
		case "aws.rds.instance":
			b.publicCompute(r, "publicly_accessible")
			b.links(r, "links.security_groups", RelProtectedBy)
		case "aws.s3.bucket":
			b.bucket(r)
		case "aws.iam.role":
			b.links(r, "links.attached_policies", RelAttaches)
		case "azure.compute.vm":
			b.azureVM(r)
		case "azure.storage.account":
			b.azureStorage(r)
		case "k8s.service":
			b.k8sService(r, resources)
		case "k8s.workload":
			b.k8sWorkload(r)
		case "k8s.role_binding":
			b.k8sBinding(r)
		}
		if n := g.Nodes[r.Key]; n.Classification != "" {
			ck := "classification:" + n.Classification
			if _, ok := g.Nodes[ck]; !ok {
				g.Nodes[ck] = &Node{Key: ck, Kind: KindDataClassification, Type: "classification", Name: n.Classification}
			}
			b.add(r.Key, ck, RelClassifiedAs, domain.RelObserved, "tag:"+domain.TagClassification)
		}
	}
	b.iam(resources)
	g.index()
	return g
}

func kindOf(typ string) string {
	switch {
	case typ == "aws.iam.role" || typ == "aws.iam.instance_profile" || typ == "k8s.service_account":
		return KindIdentity
	case typ == "aws.iam.policy" || typ == "k8s.role" || typ == "k8s.role_binding":
		return KindPolicy
	case typ == "k8s.network_policy" || typ == "azure.network.nsg" || typ == "azure.network.nic":
		return KindNetworkControl
	case strings.HasPrefix(typ, "aws.ec2.security_group"), typ == "aws.ec2.network_acl", typ == "aws.ec2.route_table",
		typ == "aws.ec2.subnet", typ == "aws.ec2.vpc", typ == "aws.ec2.internet_gateway", typ == "aws.s3.account_public_access_block":
		return KindNetworkControl
	}
	return KindResource
}

type index struct {
	byKey       map[string]*domain.Resource
	roleByARN   map[string]*domain.Resource
	policyByARN map[string]*domain.Resource
	accountPAB  *domain.Resource
}

func newIndex(rs []domain.Resource) *index {
	ix := &index{byKey: map[string]*domain.Resource{}, roleByARN: map[string]*domain.Resource{}, policyByARN: map[string]*domain.Resource{}}
	for i := range rs {
		r := &rs[i]
		ix.byKey[r.Key] = r
		arn, _ := r.Attributes["arn"].(string)
		switch r.Type {
		case "aws.iam.role":
			if arn != "" {
				ix.roleByARN[arn] = r
			}
		case "aws.iam.policy":
			if arn != "" {
				ix.policyByARN[arn] = r
			}
		case "aws.s3.account_public_access_block":
			ix.accountPAB = r
		}
	}
	return ix
}

type builder struct {
	g    *Graph
	idx  *index
	at   time.Time
	opts Options
	seen map[string]bool
}

func (b *builder) add(from, to, kind string, st domain.RelationState, evidence string) {
	if b.seen == nil {
		b.seen = map[string]bool{}
	}
	id := from + "|" + to + "|" + kind
	if b.seen[id] {
		return
	}
	b.seen[id] = true
	b.g.Relations = append(b.g.Relations, domain.Relation{From: from, To: to, Kind: kind, State: st, EvidenceRef: evidence, ObservedAt: b.at})
}

// tri is a three-valued boolean: known true, known false, or unknown.
type tri int

const (
	triFalse tri = iota
	triTrue
	triUnknown
)

func boolField(r *domain.Resource, path string) tri {
	if r.FieldStates[path] != domain.FieldKnown {
		return triUnknown
	}
	v, _ := getPath(r.Attributes, path)
	if b, ok := v.(bool); ok && b {
		return triTrue
	}
	return triFalse
}

func (b *builder) instance(r *domain.Resource) {
	b.publicCompute(r, "network.public_ip")
	b.links(r, "links.security_groups", RelProtectedBy)
	if sv, _ := getPath(r.Attributes, "links.subnet"); r.FieldStates["links.subnet"] == domain.FieldKnown {
		s, _ := sv.(string)
		if _, exists := b.idx.byKey[s]; exists {
			b.add(r.Key, s, RelInSubnet, domain.RelObserved, r.Key+"#links.subnet")
		}
	}
	// RUNS_AS: instance -> instance profile -> roles.
	if r.FieldStates["links.instance_profile"] != domain.FieldKnown {
		return
	}
	pk, _ := getPath(r.Attributes, "links.instance_profile")
	pkey, _ := pk.(string)
	prof, ok := b.idx.byKey[pkey]
	if !ok {
		b.g.Notes = append(b.g.Notes, r.Key+": instance profile not in snapshot; RUNS_AS not derived")
		return
	}
	b.add(r.Key, prof.Key, RelHasProfile, domain.RelObserved, r.Key+"#links.instance_profile")
	if prof.FieldStates["links.roles"] != domain.FieldKnown {
		b.g.Notes = append(b.g.Notes, prof.Key+": roles of instance profile unknown; RUNS_AS not derived")
		return
	}
	roles, _ := getPath(prof.Attributes, "links.roles")
	for _, rk := range toStrings(roles) {
		if _, ok := b.idx.byKey[rk]; ok {
			b.add(r.Key, rk, RelRunsAs, domain.RelObserved, prof.Key+"#links.roles")
		}
	}
}

// publicCompute derives EXPOSED_TO from "public address" AND "open ingress".
func (b *builder) publicCompute(r *domain.Resource, publicField string) {
	pub := boolField(r, publicField)
	if pub == triFalse {
		return
	}
	open := b.ingressOpen(r)
	if open == triFalse {
		return
	}
	state := domain.RelObserved
	if pub == triUnknown || open == triUnknown {
		state = domain.RelUnknown
	}
	b.add(ExternalKey, r.Key, RelExposedTo, state, r.Key+"#"+publicField+"+security_groups.ingress")
}

// ingressOpen reports whether any attached security group allows 0.0.0.0/0 or ::/0.
func (b *builder) ingressOpen(r *domain.Resource) tri {
	if r.FieldStates["links.security_groups"] != domain.FieldKnown {
		return triUnknown
	}
	v, _ := getPath(r.Attributes, "links.security_groups")
	sgs := toStrings(v)
	result := triFalse
	for _, k := range sgs {
		sg, ok := b.idx.byKey[k]
		if !ok || sg.FieldStates["ingress"] != domain.FieldKnown {
			result = triUnknown
			continue
		}
		rules, _ := sg.Attributes["ingress"].([]any)
		for _, x := range rules {
			rule, _ := x.(map[string]any)
			for _, c := range append(toStrings(rule["cidr_ipv4"]), toStrings(rule["cidr_ipv6"])...) {
				if c == "0.0.0.0/0" || c == "::/0" {
					return triTrue
				}
			}
		}
	}
	return result
}

func (b *builder) links(r *domain.Resource, path, kind string) {
	if r.FieldStates[path] != domain.FieldKnown {
		return
	}
	v, _ := getPath(r.Attributes, path)
	for _, k := range toStrings(v) {
		if _, ok := b.idx.byKey[k]; ok {
			b.add(r.Key, k, kind, domain.RelObserved, r.Key+"#"+path)
		}
	}
}

// bucket derives EXPOSED_TO from a public policy status not neutralized by
// RestrictPublicBuckets at bucket or account level.
func (b *builder) bucket(r *domain.Resource) {
	restricted := boolField(r, "public_access_block.restrict_public_buckets")
	if restricted != triTrue && b.idx.accountPAB != nil && boolField(b.idx.accountPAB, "restrict_public_buckets") == triTrue {
		restricted = triTrue
	}
	if restricted == triTrue {
		return
	}
	public := boolField(r, "policy_status.is_public")
	switch {
	case public == triFalse:
		return
	case public == triTrue && restricted == triFalse:
		b.add(ExternalKey, r.Key, RelExposedTo, domain.RelObserved, r.Key+"#policy_status.is_public")
	default:
		b.add(ExternalKey, r.Key, RelExposedTo, domain.RelUnknown, r.Key+"#policy_status.is_public+public_access_block")
	}
}

// azureVM derives EXPOSED_TO from a public IP and an NSG admitting Internet
// sources. Without any NSG the answer depends on the public IP SKU, which is
// not collected: the relation is UNKNOWN rather than absent.
func (b *builder) azureVM(r *domain.Resource) {
	b.links(r, "links.security_groups", RelProtectedBy)
	pub := boolField(r, "network.public_ip")
	if pub == triFalse {
		return
	}
	open := triUnknown
	if r.FieldStates["links.security_groups"] == domain.FieldKnown {
		v, _ := getPath(r.Attributes, "links.security_groups")
		sgs := toStrings(v)
		if len(sgs) > 0 {
			open = triFalse
			for _, k := range sgs {
				nsg, ok := b.idx.byKey[k]
				if !ok || nsg.FieldStates["security_rules"] != domain.FieldKnown {
					open = triUnknown
					continue
				}
				if azureInternetInbound(nsg) {
					open = triTrue
					break
				}
			}
		}
	}
	if open == triFalse {
		return
	}
	state := domain.RelObserved
	if pub == triUnknown || open == triUnknown {
		state = domain.RelUnknown
	}
	b.add(ExternalKey, r.Key, RelExposedTo, state, r.Key+"#network.public_ip+links.security_groups")
}

var internetSources = map[string]bool{"*": true, "internet": true, "any": true, "0.0.0.0/0": true, "::/0": true}

func azureInternetInbound(nsg *domain.Resource) bool {
	rules, _ := nsg.Attributes["security_rules"].([]any)
	for _, x := range rules {
		rule, _ := x.(map[string]any)
		dir, _ := rule["direction"].(string)
		acc, _ := rule["access"].(string)
		if !strings.EqualFold(dir, "Inbound") || !strings.EqualFold(acc, "Allow") {
			continue
		}
		for _, src := range toStrings(rule["source_prefixes"]) {
			if internetSources[strings.ToLower(src)] {
				return true
			}
		}
	}
	return false
}

// azureStorage: anonymous access needs a public container too, which is not
// collected, so an account allowing public blobs on open networks is UNKNOWN exposure.
func (b *builder) azureStorage(r *domain.Resource) {
	blob := boolField(r, "allow_blob_public_access")
	if blob == triFalse {
		return
	}
	if r.FieldStates["public_network_access"] == domain.FieldKnown && r.Attributes["public_network_access"] != "Enabled" {
		return
	}
	if r.FieldStates["network_default_action"] == domain.FieldKnown && r.Attributes["network_default_action"] == "Deny" {
		return
	}
	b.add(ExternalKey, r.Key, RelExposedTo, domain.RelUnknown, r.Key+"#allow_blob_public_access+network")
}

// k8sService: a NodePort/LoadBalancer service or one with external IPs is
// INFERRED to be reachable from outside (node and load balancer networking are
// not collected), and so are the workloads its selector matches.
func (b *builder) k8sService(r *domain.Resource, all []domain.Resource) {
	for _, f := range []string{"service_type", "external_ips"} {
		if r.FieldStates[f] != domain.FieldKnown {
			return
		}
	}
	typ, _ := r.Attributes["service_type"].(string)
	if typ != "NodePort" && typ != "LoadBalancer" && len(toStrings(r.Attributes["external_ips"])) == 0 {
		return
	}
	b.add(ExternalKey, r.Key, RelExposedTo, domain.RelInferred, r.Key+"#service_type")
	sel, _ := r.Attributes["selector"].(map[string]string)
	if r.FieldStates["selector"] != domain.FieldKnown || len(sel) == 0 {
		return
	}
	for i := range all {
		w := &all[i]
		if w.Type != "k8s.workload" || w.Region != r.Region || w.ScopeID != r.ScopeID || w.FieldStates["pod_labels"] != domain.FieldKnown {
			continue
		}
		labels, _ := w.Attributes["pod_labels"].(map[string]string)
		match := true
		for k, v := range sel {
			if labels[k] != v {
				match = false
				break
			}
		}
		if match && routable(r, w) {
			b.add(r.Key, w.Key, RelExposedTo, domain.RelInferred, r.Key+"#selector+ports")
		}
	}
}

// routable reports whether a Service port can reach the workload: a numeric
// targetPort always can (containers may listen on undeclared ports); a named one
// only when a container declares a port with that name and the same protocol.
func routable(svc, w *domain.Resource) bool {
	ports, _ := svc.Attributes["ports"].([]any)
	if len(ports) == 0 {
		return true // headless or port-less service: no evidence either way, keep the selector match
	}
	containers, _ := w.Attributes["containers"].([]any)
	for _, x := range ports {
		p, _ := x.(map[string]any)
		named, _ := p["target_port_named"].(bool)
		if !named {
			return true
		}
		for _, cx := range containers {
			c, _ := cx.(map[string]any)
			cports, _ := c["ports"].([]any)
			for _, cpx := range cports {
				cp, _ := cpx.(map[string]any)
				if cp["name"] == p["target_port"] && strings.EqualFold(fmt.Sprint(cp["protocol"]), fmt.Sprint(p["protocol"])) {
					return true
				}
			}
		}
	}
	return false
}

func (b *builder) k8sWorkload(r *domain.Resource) {
	if r.FieldStates["links.service_account"] != domain.FieldKnown {
		return
	}
	sa, _ := getPath(r.Attributes, "links.service_account")
	if k, _ := sa.(string); k != "" {
		if _, ok := b.idx.byKey[k]; ok {
			b.add(r.Key, k, RelRunsAs, domain.RelObserved, r.Key+"#service_account")
		}
	}
}

func (b *builder) k8sBinding(r *domain.Resource) {
	if r.FieldStates["links.role"] != domain.FieldKnown || r.FieldStates["links.service_accounts"] != domain.FieldKnown {
		return
	}
	rv, _ := getPath(r.Attributes, "links.role")
	role, _ := rv.(string)
	if _, ok := b.idx.byKey[role]; !ok {
		return
	}
	sv, _ := getPath(r.Attributes, "links.service_accounts")
	for _, sa := range toStrings(sv) {
		if _, ok := b.idx.byKey[sa]; ok {
			b.add(sa, role, RelBoundTo, domain.RelObserved, r.Key+"#subjects")
		}
	}
}

// AddFindings attaches finding nodes (HAS_FINDING, OBSERVED) for visualization.
func (g *Graph) AddFindings(fs []domain.Finding) {
	for _, f := range fs {
		if _, ok := g.Nodes[f.ResourceKey]; !ok {
			continue
		}
		k := "finding:" + f.Fingerprint
		g.Nodes[k] = &Node{Key: k, Kind: KindFinding, Type: f.PolicyID, Name: f.PolicyID + " " + string(f.Severity)}
		g.Relations = append(g.Relations, domain.Relation{From: f.ResourceKey, To: k, Kind: RelHasFinding, State: domain.RelObserved, EvidenceRef: "evaluation:" + f.PolicyID, ObservedAt: f.Evidence.ObservedAt})
	}
	g.index()
}

func (g *Graph) index() {
	sort.SliceStable(g.Relations, func(i, j int) bool {
		a, b := g.Relations[i], g.Relations[j]
		if a.From != b.From {
			return a.From < b.From
		}
		if a.To != b.To {
			return a.To < b.To
		}
		return a.Kind < b.Kind
	})
	g.out = map[string][]int{}
	g.in = map[string][]int{}
	for i, r := range g.Relations {
		g.out[r.From] = append(g.out[r.From], i)
		g.in[r.To] = append(g.in[r.To], i)
	}
}

// Out returns relations leaving key, sorted deterministically.
func (g *Graph) Out(key string) []domain.Relation {
	out := make([]domain.Relation, 0, len(g.out[key]))
	for _, i := range g.out[key] {
		out = append(out, g.Relations[i])
	}
	return out
}

// In returns relations arriving at key.
func (g *Graph) In(key string) []domain.Relation {
	out := make([]domain.Relation, 0, len(g.in[key]))
	for _, i := range g.in[key] {
		out = append(out, g.Relations[i])
	}
	return out
}

// FromParts rebuilds a graph from stored nodes and relations (used when a
// snapshot is read back from PostgreSQL or a labelled fixture).
func FromParts(snapshotID string, nodes []Node, rels []domain.Relation) *Graph {
	g := &Graph{SnapshotID: snapshotID, Nodes: map[string]*Node{}}
	for i := range nodes {
		n := nodes[i]
		g.Nodes[n.Key] = &n
	}
	g.Relations = append(g.Relations, rels...)
	g.index()
	return g
}

// Subgraph returns at most maxNodes nodes around a center (or the highest-degree
// nodes when center is empty) and the relations between them.
func (g *Graph) Subgraph(center string, maxNodes int) ([]Node, []domain.Relation, bool) {
	if maxNodes <= 0 {
		maxNodes = 200
	}
	selected := map[string]bool{}
	var order []string
	pick := func(k string) {
		if !selected[k] && len(order) < maxNodes {
			if _, ok := g.Nodes[k]; ok {
				selected[k] = true
				order = append(order, k)
			}
		}
	}
	if center != "" {
		queue := []string{center}
		pick(center)
		for len(queue) > 0 && len(order) < maxNodes {
			k := queue[0]
			queue = queue[1:]
			for _, r := range append(g.Out(k), g.In(k)...) {
				for _, n := range []string{r.From, r.To} {
					if !selected[n] {
						pick(n)
						queue = append(queue, n)
					}
				}
			}
		}
	} else {
		keys := make([]string, 0, len(g.Nodes))
		for k := range g.Nodes {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			di, dj := len(g.out[keys[i]])+len(g.in[keys[i]]), len(g.out[keys[j]])+len(g.in[keys[j]])
			if di != dj {
				return di > dj
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			pick(k)
		}
	}
	nodes := make([]Node, 0, len(order))
	for _, k := range order {
		nodes = append(nodes, *g.Nodes[k])
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Key < nodes[j].Key })
	var rels []domain.Relation
	for _, r := range g.Relations {
		if selected[r.From] && selected[r.To] {
			rels = append(rels, r)
		}
	}
	return nodes, rels, len(g.Nodes) > len(order)
}

func getPath(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func toStrings(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{t}
	}
	return nil
}
