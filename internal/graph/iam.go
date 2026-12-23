package graph

// IAM-derived relations (POLICY_GRANTS, MAY_ASSUME) decided by the policy
// evaluator in internal/iampolicy: identity policies, the permissions
// boundary, the resource-based policy (bucket policy, trust policy) and
// owner-supplied SCPs/RCPs, with conditions on unknown request context giving
// UNKNOWN. An ALLOW becomes an INFERRED relation, never OBSERVED: it is what
// the policies read allow under the documented rules, not effective access.

import (
	"sort"
	"strings"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

// principalInfo is an IAM role seen as a principal.
type principalInfo struct {
	res           *domain.Resource
	arn           string
	account       string
	identity      []iampolicy.Statement
	boundary      []iampolicy.Statement
	hasBoundary   bool
	boundaryKnown bool
	assumes       bool // an Allow statement can cover sts:AssumeRole
}

// target is a data store a role may be granted access to.
type target struct {
	r           *domain.Resource
	name        string
	account     string
	policy      []iampolicy.Statement
	policyKnown bool
}

func (b *builder) iam(resources []domain.Resource) {
	var roles []*principalInfo
	byARN := map[string]*principalInfo{}
	for i := range resources {
		r := &resources[i]
		if r.Type != "aws.iam.role" {
			continue
		}
		p := b.principalOf(r)
		roles = append(roles, p)
		if p.arn != "" {
			byARN[p.arn] = p
		}
	}
	b.grantEdges(resources, roles)
	b.assumeEdges(roles, byARN)
}

func (b *builder) document(arn string) (map[string]any, bool) {
	if doc, ok := iampolicy.WellKnownManaged[arn]; ok {
		return doc, true
	}
	if p, ok := b.idx.policyByARN[arn]; ok && p.FieldStates["document"] == domain.FieldKnown {
		doc, _ := p.Attributes["document"].(map[string]any)
		return doc, true
	}
	return nil, false
}

func (b *builder) principalOf(r *domain.Resource) *principalInfo {
	p := &principalInfo{res: r}
	if r.FieldStates["arn"] == domain.FieldKnown {
		p.arn, _ = r.Attributes["arn"].(string)
	}
	p.account = accountOf(r, p.arn)
	if r.FieldStates["inline_policies"] == domain.FieldKnown {
		list, _ := r.Attributes["inline_policies"].([]any)
		for _, x := range list {
			m, _ := x.(map[string]any)
			doc, _ := m["document"].(map[string]any)
			p.identity = append(p.identity, iampolicy.Statements(doc)...)
		}
	}
	if r.FieldStates["attached_policy_arns"] == domain.FieldKnown {
		for _, arn := range toStrings(r.Attributes["attached_policy_arns"]) {
			if doc, ok := b.document(arn); ok {
				p.identity = append(p.identity, iampolicy.Statements(doc)...)
			}
		}
	}
	if r.FieldStates["links.attached_policies"] == domain.FieldKnown {
		v, _ := getPath(r.Attributes, "links.attached_policies")
		for _, k := range toStrings(v) {
			if pol, ok := b.idx.byKey[k]; ok && pol.FieldStates["document"] == domain.FieldKnown {
				doc, _ := pol.Attributes["document"].(map[string]any)
				p.identity = append(p.identity, iampolicy.Statements(doc)...)
			}
		}
	}
	if r.FieldStates["permissions_boundary_arn"] == domain.FieldKnown {
		if arn, _ := r.Attributes["permissions_boundary_arn"].(string); arn != "" {
			p.hasBoundary = true
			if doc, ok := b.document(arn); ok {
				p.boundary, p.boundaryKnown = iampolicy.Statements(doc), true
			}
		}
	}
	for _, s := range p.identity {
		if s.Effect == "Allow" && (len(s.NotActions) > 0 || matchesAny(s.Actions, "sts:AssumeRole")) {
			p.assumes = true
		}
	}
	return p
}

func matchesAny(patterns []string, action string) bool {
	for _, x := range patterns {
		if iampolicy.ActionMatches(x, action) {
			return true
		}
	}
	return false
}

// accountOf returns the account of a resource: from its ARN, or from the scan
// scope of a live or recorded AWS snapshot. A Terraform plan does not name the
// account.
func accountOf(r *domain.Resource, arn string) string {
	if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 && isAccount(parts[4]) {
		return parts[4]
	}
	if r.Terraform == nil && r.Provider == "aws" && isAccount(r.ScopeID) {
		return r.ScopeID
	}
	return ""
}

func isAccount(s string) bool {
	if len(s) != 12 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// sameAccount compares accounts when both are known. Otherwise resources of
// one scan scope (an AWS account, a Terraform workspace) are taken to share an
// account: a workspace whose providers span accounts is a documented limit.
func sameAccount(pa, ta string, p, t *domain.Resource) iampolicy.Tri {
	if pa != "" && ta != "" {
		if pa == ta {
			return iampolicy.True
		}
		return iampolicy.False
	}
	if p.Provider == t.Provider && p.ScopeID == t.ScopeID {
		return iampolicy.True
	}
	return iampolicy.Unknown
}

// context lists the request-context keys known at scan time for a role session.
func (b *builder) context(p *principalInfo, targetAccount string) *iampolicy.Context {
	c := iampolicy.NewContext().Set("aws:PrincipalType", "AssumedRole").Set("aws:PrincipalIsAWSService", "false").
		SetAbsent("aws:username", "aws:PrincipalServiceName", "aws:PrincipalServiceNamesList")
	if p.arn != "" {
		c.Set("aws:PrincipalArn", p.arn)
	}
	if p.account != "" {
		c.Set("aws:PrincipalAccount", p.account)
	}
	if p.res.FieldStates["tags"] == domain.FieldKnown {
		for k, v := range p.res.Tags {
			c.Set("aws:PrincipalTag/"+k, v)
		}
		c.Complete("aws:PrincipalTag/")
	}
	if targetAccount != "" {
		c.Set("aws:ResourceAccount", targetAccount)
	}
	return c
}

func (b *builder) policies(p *principalInfo, resource []iampolicy.Statement, resourceKnown bool) iampolicy.Policies {
	return iampolicy.Policies{Identity: p.identity, Resource: resource, ResourceKnown: resourceKnown,
		Boundary: p.boundary, HasBoundary: p.hasBoundary, BoundaryKnown: p.boundaryKnown,
		SCPs: b.opts.SCPs, RCPs: b.opts.RCPs}
}

func relState(d iampolicy.Decision) (domain.RelationState, bool) {
	switch d.Effect {
	case "ALLOW":
		return domain.RelInferred, true
	case "UNKNOWN":
		return domain.RelUnknown, true
	}
	return "", false
}

// grantEdges derives POLICY_GRANTS (INFERRED or UNKNOWN, never OBSERVED).
func (b *builder) grantEdges(resources []domain.Resource, roles []*principalInfo) {
	s3ByName := map[string][]*target{}
	var s3All, rdsAll, openPolicy []*target
	byPrincipal := map[string][]*target{}
	for i := range resources {
		r := &resources[i]
		switch r.Type {
		case "aws.s3.bucket":
			if r.FieldStates["name"] != domain.FieldKnown {
				continue
			}
			t := &target{r: r, account: accountOf(r, "")}
			t.name, _ = r.Attributes["name"].(string)
			if r.FieldStates["policy"] == domain.FieldKnown {
				doc, _ := r.Attributes["policy"].(map[string]any)
				t.policy, t.policyKnown = iampolicy.Statements(doc), true
				open := false
				for _, s := range t.policy {
					if s.Effect != "Allow" {
						continue
					}
					if s.AnyPrincipal || len(s.NotPrincipals) > 0 {
						open = true
						continue
					}
					for _, v := range s.Principals["AWS"] {
						byPrincipal[v] = append(byPrincipal[v], t)
					}
				}
				if open {
					openPolicy = append(openPolicy, t)
				}
			}
			s3ByName[t.name] = append(s3ByName[t.name], t)
			s3All = append(s3All, t)
		case "aws.rds.instance":
			if r.FieldStates["identifier"] != domain.FieldKnown {
				continue
			}
			arn, _ := r.Attributes["arn"].(string)
			// RDS has no resource-based policies: the layer is known and empty.
			rdsAll = append(rdsAll, &target{r: r, account: accountOf(r, arn), policyKnown: true})
		}
	}
	for _, p := range roles {
		var cands []*target
		seen := map[string]bool{}
		addAll := func(ts []*target) {
			for _, t := range ts {
				if !seen[t.r.Key] {
					seen[t.r.Key] = true
					cands = append(cands, t)
				}
			}
		}
		addAll(identityCandidates(p.identity, s3ByName, s3All, rdsAll))
		if p.arn != "" {
			addAll(byPrincipal[p.arn])
		}
		if p.account != "" {
			addAll(byPrincipal[p.account])
			addAll(byPrincipal["arn:aws:iam::"+p.account+":root"])
		}
		addAll(openPolicy)
		for _, t := range cands {
			b.grantEdge(p, t)
		}
	}
}

func (b *builder) grantEdge(p *principalInfo, t *target) {
	action := DataActions[t.r.Type][0]
	pols := b.policies(p, t.policy, t.policyKnown)
	same := sameAccount(p.account, t.account, p.res, t.r)
	ctx := b.context(p, t.account)
	var best iampolicy.Decision
	rank := map[string]int{"ALLOW": 3, "UNKNOWN": 2, "DENY": 1}
	for _, s := range subjects(t, p.identity) {
		d := iampolicy.Evaluate(iampolicy.Request{Action: action, Resource: s.arn, SameAccount: same, Context: ctx,
			Principal: iampolicy.Principal{Type: "role", ARN: p.arn, Account: p.account}}, pols)
		if d.Effect == "ALLOW" && s.idNotCollected {
			d.Effect, d.Reason = "UNKNOWN", "RESOURCE_ID_NOT_COLLECTED"
		}
		if rank[d.Effect] > rank[best.Effect] {
			best = d
		}
	}
	if st, ok := relState(best); ok {
		b.add(p.res.Key, t.r.Key, RelPolicyGrants, st, p.res.Key+"#iam-eval:"+action+":"+best.Reason)
	}
}

type subject struct {
	arn            string
	idNotCollected bool // names an RDS DbiResourceId, which is not collected
}

// subjects are the ARNs a data action is evaluated on: a representative object
// of the bucket, plus one object per key pattern the policies name, so a grant
// or deny limited to a prefix is not missed. Wildcards are instantiated.
func subjects(t *target, identity []iampolicy.Statement) []subject {
	var out []subject
	seen := map[string]bool{}
	add := func(s subject) {
		if !seen[s.arn] && len(out) < 9 {
			seen[s.arn] = true
			out = append(out, s)
		}
	}
	patterns := func(fn func(string)) {
		for _, list := range [][]iampolicy.Statement{identity, t.policy} {
			for _, s := range list {
				for _, p := range s.Resources {
					if !strings.Contains(p, "${") {
						fn(p)
					}
				}
			}
		}
	}
	switch t.r.Type {
	case "aws.s3.bucket":
		base := "arn:aws:s3:::" + t.name + "/"
		add(subject{arn: base + "object"})
		patterns(func(p string) {
			rest, ok := strings.CutPrefix(p, "arn:aws:s3:::")
			if !ok {
				return
			}
			bucketPart, key, hasKey := strings.Cut(rest, "/")
			if hasKey && iampolicy.ResourceMatches(bucketPart, t.name) {
				add(subject{arn: base + instantiate(key)})
			}
		})
	case "aws.rds.instance":
		acct := t.account
		if acct == "" {
			acct = "*"
		}
		add(subject{arn: "arn:aws:rds-db:" + t.r.Region + ":" + acct + ":dbuser:*/*"})
		patterns(func(p string) {
			parts := strings.SplitN(p, ":", 6)
			if len(parts) != 6 || parts[2] != "rds-db" || !iampolicy.ResourceMatches(parts[3], t.r.Region) ||
				(t.account != "" && !iampolicy.ResourceMatches(parts[4], t.account)) {
				return
			}
			id, _, _ := strings.Cut(strings.TrimPrefix(parts[5], "dbuser:"), "/")
			add(subject{arn: instantiate(p), idNotCollected: !strings.ContainsAny(id, "*?")})
		})
	}
	return out
}

func instantiate(p string) string {
	return strings.NewReplacer("*", "x", "?", "x").Replace(p)
}

// identityCandidates returns the data stores a role's Allow statements could name.
func identityCandidates(stmts []iampolicy.Statement, s3ByName map[string][]*target, s3All, rdsAll []*target) []*target {
	allS3, allRDS := false, false
	named := map[string]bool{}
	for _, st := range stmts {
		if st.Effect != "Allow" {
			continue
		}
		if len(st.NotResources) > 0 {
			allS3, allRDS = true, true
			continue
		}
		for _, p := range st.Resources {
			switch {
			case strings.HasPrefix(p, "arn:aws:s3:::"):
				bucket, _, _ := strings.Cut(strings.TrimPrefix(p, "arn:aws:s3:::"), "/")
				if strings.ContainsAny(bucket, "*?") || strings.Contains(bucket, "${") {
					allS3 = true
				} else {
					named[bucket] = true
				}
			case strings.HasPrefix(p, "arn:aws:rds-db:"):
				allRDS = true
			case strings.HasPrefix(p, "arn:aws:s3") || strings.HasPrefix(p, "arn:aws:rds"):
				// other S3/RDS ARN forms (access points, clusters): not data paths here
			case strings.ContainsAny(p, "*?"):
				allS3, allRDS = true, true
			}
		}
	}
	var out []*target
	if allS3 {
		out = append(out, s3All...)
	} else {
		names := make([]string, 0, len(named))
		for n := range named {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			out = append(out, s3ByName[n]...)
		}
	}
	if allRDS {
		out = append(out, rdsAll...)
	}
	return out
}

// assumeEdges derives MAY_ASSUME from trust policies: an explicit role ARN, or
// an account or "*" principal combined with the source role's own policies.
func (b *builder) assumeEdges(roles []*principalInfo, byARN map[string]*principalInfo) {
	var assumers []*principalInfo
	for _, p := range roles {
		if p.assumes && p.arn != "" {
			assumers = append(assumers, p)
		}
	}
	for _, t := range roles {
		r := t.res
		if r.FieldStates["trust_policy"] != domain.FieldKnown {
			continue
		}
		doc, _ := r.Attributes["trust_policy"].(map[string]any)
		trust := iampolicy.Statements(doc)
		var cands []*principalInfo
		seen := map[string]bool{r.Key: true}
		add := func(p *principalInfo) {
			if !seen[p.res.Key] {
				seen[p.res.Key] = true
				cands = append(cands, p)
			}
		}
		broad := false
		for _, s := range trust {
			if s.Effect != "Allow" {
				continue
			}
			if s.AnyPrincipal || len(s.NotPrincipals) > 0 {
				broad = true
				continue
			}
			for _, v := range s.Principals["AWS"] {
				if src, ok := byARN[v]; ok {
					add(src)
				} else if isAccount(v) || strings.HasSuffix(v, ":root") {
					broad = true
				}
			}
		}
		if broad {
			for _, a := range assumers {
				add(a)
			}
		}
		for _, src := range cands {
			d := iampolicy.Evaluate(iampolicy.Request{Action: "sts:AssumeRole", Resource: t.arn,
				SameAccount: sameAccount(src.account, t.account, src.res, r), Context: b.context(src, t.account),
				Principal: iampolicy.Principal{Type: "role", ARN: src.arn, Account: src.account}}, b.policies(src, trust, true))
			if st, ok := relState(d); ok {
				b.add(src.res.Key, r.Key, RelMayAssume, st, r.Key+"#trust_policy:"+d.Reason)
			}
		}
	}
}
