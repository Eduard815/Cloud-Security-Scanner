package iampolicy

// This file implements the AWS policy evaluation logic (IAM User Guide, "Policy
// evaluation logic" and "Cross-account policy evaluation logic") over policy text,
// with three-valued results: a condition that depends on request context unknown
// at scan time (source IP, MFA, time, TLS, ...) makes the decision UNKNOWN, never
// ALLOW. An ALLOW is therefore "the policies read allow it under the documented
// rules", not effective access: layers that were not read are listed in
// Decision.Unevaluated, and ACLs, VPC endpoint policies, KMS key policies and
// service-specific rules are out of scope.

import (
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Tri is a three-valued truth value.
type Tri int8

const (
	False Tri = iota
	True
	Unknown
)

func (t Tri) String() string {
	switch t {
	case True:
		return "true"
	case False:
		return "false"
	}
	return "unknown"
}

func and(a, b Tri) Tri {
	if a == False || b == False {
		return False
	}
	if a == Unknown || b == Unknown {
		return Unknown
	}
	return True
}

func or(a, b Tri) Tri {
	if a == True || b == True {
		return True
	}
	if a == Unknown || b == Unknown {
		return Unknown
	}
	return False
}

func not(a Tri) Tri {
	switch a {
	case True:
		return False
	case False:
		return True
	}
	return Unknown
}

func triOf(b bool) Tri {
	if b {
		return True
	}
	return False
}

// Condition is one key test of a statement's Condition block.
type Condition struct {
	Operator string // as written, e.g. "ForAnyValue:StringLikeIfExists"
	Key      string
	Values   []string
}

// Context holds the request-context keys known at scan time. Keys match
// case-insensitively. A key that is not set is UNKNOWN (it depends on the
// request at run time), unless it was declared absent or falls under a prefix
// declared complete (for example every aws:PrincipalTag/ key when the
// principal's tags were read).
type Context struct {
	values   map[string][]string
	absent   map[string]bool
	complete []string
}

// NewContext returns an empty context: every key is UNKNOWN.
func NewContext() *Context {
	return &Context{values: map[string][]string{}, absent: map[string]bool{}}
}

// Set records a key present in the request with the given values.
func (c *Context) Set(key string, vals ...string) *Context {
	c.values[strings.ToLower(key)] = vals
	return c
}

// SetAbsent records keys known not to be in the request.
func (c *Context) SetAbsent(keys ...string) *Context {
	for _, k := range keys {
		c.absent[strings.ToLower(k)] = true
	}
	return c
}

// Complete declares that every key with this prefix is known: one not set is absent.
func (c *Context) Complete(prefix string) *Context {
	c.complete = append(c.complete, strings.ToLower(prefix))
	return c
}

// lookup returns the key's values and whether it is present (True), absent
// (False) or unknown.
func (c *Context) lookup(key string) ([]string, Tri) {
	if c == nil {
		return nil, Unknown
	}
	k := strings.ToLower(key)
	if v, ok := c.values[k]; ok {
		return v, True
	}
	if c.absent[k] {
		return nil, False
	}
	for _, p := range c.complete {
		if strings.HasPrefix(k, p) {
			return nil, False
		}
	}
	return nil, Unknown
}

// Principal is the identity making the request.
type Principal struct {
	Type       string // role | user | service
	ARN        string // role or user ARN ("" when not known)
	SessionARN string // assumed-role session ARN, when a resource policy may name it
	Account    string // "" when not known
	Service    string // for Type service, e.g. ec2.amazonaws.com
}

// Request is one action on one resource.
type Request struct {
	Action    string
	Resource  string
	Principal Principal
	// SameAccount says whether the principal and the resource belong to the
	// same account (Unknown when either account is unknown).
	SameAccount Tri
	Context     *Context
}

// Policies are the policy layers that apply to a request.
type Policies struct {
	Identity []Statement
	// Resource is the resource-based policy (a bucket policy, a role trust
	// policy). ResourceKnown false: the resource may have a policy that was not
	// read; in the same account it can then only add denies, which are listed
	// as unevaluated, while a cross-account request cannot be decided.
	Resource      []Statement
	ResourceKnown bool
	// Boundary: a permissions boundary is attached (HasBoundary); its document
	// was read (BoundaryKnown). A boundary known to exist but not read makes an
	// identity-based allow UNKNOWN.
	Boundary      []Statement
	HasBoundary   bool
	BoundaryKnown bool
	// Session policies are only known when supplied.
	Session    []Statement
	HasSession bool
	// SCPs and RCPs: one entry per level of the organization (root, OUs,
	// account); at every level some policy must allow. nil: not supplied.
	SCPs [][]Statement
	RCPs [][]Statement
}

// Decision is the result of an evaluation.
type Decision struct {
	Effect      string   `json:"effect"` // ALLOW | DENY | UNKNOWN
	Reason      string   `json:"reason"`
	Statements  []string `json:"statements,omitempty"`
	UnknownKeys []string `json:"unknown_keys,omitempty"`
	Unevaluated []string `json:"unevaluated,omitempty"`
}

// Decision reasons.
const (
	ReasonExplicitDeny        = "EXPLICIT_DENY"
	ReasonImplicitDeny        = "IMPLICIT_DENY"
	ReasonAllowed             = "ALLOWED"
	ReasonConditionUnknown    = "DEPENDS_ON_REQUEST_CONTEXT"
	ReasonDenyMayApply        = "DENY_MAY_APPLY"
	ReasonBoundaryUnknown     = "BOUNDARY_NOT_READ"
	ReasonResourcePolicyUnkn  = "RESOURCE_POLICY_NOT_READ"
	ReasonAccountRelationUnkn = "ACCOUNT_RELATION_UNKNOWN"
)

// principal match kinds of a resource-based policy statement.
const (
	pkNone    = iota
	pkDirect  // names the user ARN or the role session ARN
	pkRole    // names the role ARN, a service, or "*"
	pkAccount // names the account (root or ID)
)

type evaluator struct {
	req      Request
	unknowns map[string]bool
	trace    []string
}

// layer kinds
const (
	layerIdentity = "identity"
	layerResource = "resource"
	layerBoundary = "boundary"
	layerSession  = "session"
	layerSCP      = "scp"
	layerRCP      = "rcp"
)

// Evaluate applies the AWS policy evaluation logic to a request.
func Evaluate(req Request, p Policies) Decision {
	e := &evaluator{req: req, unknowns: map[string]bool{}}
	d := Decision{}
	if p.SCPs == nil {
		d.Unevaluated = append(d.Unevaluated, "service control policies not supplied")
	}
	if p.RCPs == nil {
		d.Unevaluated = append(d.Unevaluated, "resource control policies not supplied")
	}
	if !p.HasSession {
		d.Unevaluated = append(d.Unevaluated, "session policies are not known at scan time")
	}
	if !p.ResourceKnown {
		d.Unevaluated = append(d.Unevaluated, "resource-based policy not read")
	}

	// 1. Explicit deny in any layer wins.
	denyUnknown := False
	check := func(layer string, stmts []Statement) bool {
		for i, s := range stmts {
			if s.Effect != "Deny" {
				continue
			}
			a, _ := e.applies(layer, s)
			switch a {
			case True:
				d.Statements = append(d.Statements, label(layer, i, s))
				return true
			case Unknown:
				denyUnknown = Unknown
				e.trace = append(e.trace, label(layer, i, s))
			}
		}
		return false
	}
	explicit := check(layerIdentity, p.Identity) || check(layerResource, p.Resource) ||
		check(layerBoundary, p.Boundary) || check(layerSession, p.Session)
	for _, lvl := range p.SCPs {
		explicit = explicit || check(layerSCP, lvl)
	}
	for _, lvl := range p.RCPs {
		explicit = explicit || check(layerRCP, lvl)
	}
	if explicit {
		d.Effect, d.Reason = "DENY", ReasonExplicitDeny
		return e.finish(d)
	}

	// 2. Allows by layer.
	allowIn := func(layer string, stmts []Statement) (Tri, int) {
		res, kind := False, pkNone
		for i, s := range stmts {
			if s.Effect != "Allow" {
				continue
			}
			a, k := e.applies(layer, s)
			if a != False {
				d.Statements = append(d.Statements, label(layer, i, s))
			}
			if a == True && (kind == pkNone || k < kind) {
				kind = k
			}
			res = or(res, a)
		}
		return res, kind
	}
	orgOK := func(layer string, levels [][]Statement) Tri {
		ok := True
		for _, lvl := range levels {
			a, _ := allowIn(layer, lvl)
			ok = and(ok, a)
		}
		return ok
	}
	scpOK, rcpOK := orgOK(layerSCP, p.SCPs), orgOK(layerRCP, p.RCPs)

	if req.Principal.Type == "service" {
		// A service principal is authorized by the resource-based policy alone.
		a := Unknown
		if p.ResourceKnown {
			a, _ = allowIn(layerResource, p.Resource)
		}
		return e.decide(d, and(a, rcpOK), denyUnknown, ReasonResourcePolicyUnkn)
	}

	identity, _ := allowIn(layerIdentity, p.Identity)
	boundary := True
	if p.HasBoundary {
		if p.BoundaryKnown {
			boundary, _ = allowIn(layerBoundary, p.Boundary)
		} else {
			boundary = Unknown
		}
	}
	session := True
	if p.HasSession {
		session, _ = allowIn(layerSession, p.Session)
	}
	limited := and(boundary, session)
	identityPath := and(identity, limited)

	// Resource-based grants by principal kind.
	rDirect, rRole, rAccount := False, False, False
	if p.ResourceKnown {
		for i, s := range p.Resource {
			if s.Effect != "Allow" {
				continue
			}
			a, k := e.applies(layerResource, s)
			if a == False {
				continue
			}
			d.Statements = append(d.Statements, label(layerResource, i, s))
			switch k {
			case pkDirect:
				rDirect = or(rDirect, a)
			case pkAccount:
				rAccount = or(rAccount, a)
			default:
				rRole = or(rRole, a)
			}
		}
	}
	// Same account: either path suffices; a grant to the account delegates to
	// identity policies, and a grant to the role ARN or "*" stays limited by the
	// boundary and session policies (a grant to the session or user ARN does not).
	same := identityPath
	if p.ResourceKnown {
		same = or(identityPath, or(rDirect, and(rRole, limited)))
	}
	// Cross account: both the identity side and the resource policy must allow.
	cross := and(identityPath, or(rDirect, or(rRole, rAccount)))
	if !p.ResourceKnown {
		cross = and(identityPath, Unknown)
	}
	var permitted Tri
	reason := ReasonConditionUnknown
	switch req.SameAccount {
	case True:
		permitted = same
	case False:
		permitted = cross
		if !p.ResourceKnown {
			reason = ReasonResourcePolicyUnkn
		}
	default:
		permitted = Unknown
		if same == cross {
			permitted = same
		}
		if same != cross {
			reason = ReasonAccountRelationUnkn
		}
	}
	if p.HasBoundary && !p.BoundaryKnown && identity != False && permitted == Unknown {
		reason = ReasonBoundaryUnknown
	}
	return e.decide(d, and(permitted, and(scpOK, rcpOK)), denyUnknown, reason)
}

func (e *evaluator) decide(d Decision, allowed, denyUnknown Tri, unknownReason string) Decision {
	switch {
	case allowed == False:
		d.Effect, d.Reason = "DENY", ReasonImplicitDeny
		d.Statements = nil
	case allowed == True && denyUnknown == False:
		d.Effect, d.Reason = "ALLOW", ReasonAllowed
	case allowed == True:
		d.Effect, d.Reason = "UNKNOWN", ReasonDenyMayApply
		d.Statements = append(d.Statements, e.trace...)
	default:
		d.Effect, d.Reason = "UNKNOWN", unknownReason
	}
	return e.finish(d)
}

func (e *evaluator) finish(d Decision) Decision {
	for k := range e.unknowns {
		d.UnknownKeys = append(d.UnknownKeys, k)
	}
	sort.Strings(d.UnknownKeys)
	if d.Effect != "UNKNOWN" {
		d.UnknownKeys = nil
	}
	d.Statements = dedupe(d.Statements)
	return d
}

func label(layer string, i int, s Statement) string {
	if s.Sid != "" {
		return layer + ":" + s.Sid
	}
	return layer + ":#" + strconv.Itoa(i)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// applies reports whether a statement applies to the request, and for a
// resource-based statement how it names the principal.
func (e *evaluator) applies(layer string, s Statement) (Tri, int) {
	var action Tri
	switch {
	case len(s.Actions) > 0:
		action = triOf(anyMatch(s.Actions, e.req.Action, ActionMatches))
	case len(s.NotActions) > 0:
		action = triOf(!anyMatch(s.NotActions, e.req.Action, ActionMatches))
	default:
		return False, pkNone
	}
	if action == False {
		return False, pkNone
	}
	var res Tri
	switch {
	case len(s.Resources) > 0:
		res = e.resources(s.Resources)
	case len(s.NotResources) > 0:
		res = not(e.resources(s.NotResources))
	case layer == layerResource:
		res = True // a role trust policy has no Resource element
	default:
		return False, pkNone
	}
	if res == False {
		return False, pkNone
	}
	princ, kind := True, pkRole
	if layer == layerResource || layer == layerRCP {
		princ, kind = e.principal(s)
		if princ == False {
			return False, pkNone
		}
	}
	return and(and(action, res), and(princ, e.conditions(s.Conditions))), kind
}

func (e *evaluator) resources(patterns []string) Tri {
	out := False
	for _, p := range patterns {
		pat, st := e.expand(p)
		switch st {
		case Unknown:
			out = or(out, Unknown)
		case True:
			out = or(out, triOf(ResourceMatches(pat, e.req.Resource)))
		}
	}
	return out
}

func (e *evaluator) principal(s Statement) (Tri, int) {
	if s.AnyPrincipal {
		return True, pkRole
	}
	if len(s.NotPrincipals) > 0 {
		m, _ := e.principalIn(s.NotPrincipals)
		return not(m), pkRole
	}
	return e.principalIn(s.Principals)
}

func (e *evaluator) principalIn(ps map[string][]string) (Tri, int) {
	p := e.req.Principal
	out, kind := False, pkNone
	best := func(t Tri, k int) {
		if t == True && (kind == pkNone || k < kind || out != True) {
			kind = k
		} else if t == Unknown && kind == pkNone {
			kind = k
		}
		out = or(out, t)
	}
	for typ, vals := range ps {
		for _, v := range vals {
			switch typ {
			case "AWS":
				switch {
				case v == "*":
					best(True, pkRole)
				case isAccountID(v) || (strings.HasPrefix(v, "arn:aws:iam::") && strings.HasSuffix(v, ":root")):
					acct := strings.TrimSuffix(strings.TrimPrefix(v, "arn:aws:iam::"), ":root")
					best(eqKnown(p.Account, acct), pkAccount)
				case p.SessionARN != "" && v == p.SessionARN, p.Type == "user" && v == p.ARN && p.ARN != "":
					best(True, pkDirect)
				case p.Type == "role":
					best(eqKnown(p.ARN, v), pkRole)
				case p.Type == "user":
					best(eqKnown(p.ARN, v), pkDirect)
				}
			case "Service":
				if p.Type == "service" {
					best(triOf(strings.EqualFold(v, p.Service)), pkRole)
				}
			}
		}
	}
	return out, kind
}

func eqKnown(have, want string) Tri {
	if have == "" {
		return Unknown
	}
	return triOf(have == want)
}

func isAccountID(s string) bool {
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

// expand substitutes policy variables (${aws:username}, ${aws:PrincipalTag/x},
// ${*}, ${?}, ${$}, and ${key, 'default'}). It returns Unknown when a variable
// depends on unknown context, and False when a variable has no value (the
// element then does not match, as in IAM).
func (e *evaluator) expand(s string) (string, Tri) {
	if !strings.Contains(s, "${") {
		return s, True
	}
	var b strings.Builder
	state := True
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.Index(s[i:], "}")
		if j < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:i])
		inner := s[i+2 : i+j]
		s = s[i+j+1:]
		switch inner {
		case "*", "?", "$":
			b.WriteString(inner)
			continue
		}
		key, def, hasDef := strings.Cut(inner, ",")
		key = strings.TrimSpace(key)
		vals, st := e.req.Context.lookup(key)
		switch {
		case st == True && len(vals) > 0:
			b.WriteString(vals[0])
		case st == Unknown:
			e.unknowns[key] = true
			state = and(state, Unknown)
		case hasDef:
			b.WriteString(strings.Trim(strings.TrimSpace(def), "'"))
		default:
			return "", False
		}
	}
	if state == Unknown {
		return "", Unknown
	}
	return b.String(), True
}

func (e *evaluator) conditions(cs []Condition) Tri {
	out := True
	for _, c := range cs {
		out = and(out, e.condition(c))
		if out == False {
			return False
		}
	}
	return out
}

func (e *evaluator) condition(c Condition) Tri {
	op := c.Operator
	set := ""
	if i := strings.Index(op, ":"); i >= 0 {
		set, op = op[:i], op[i+1:]
	}
	ifExists := strings.HasSuffix(op, "IfExists")
	op = strings.TrimSuffix(op, "IfExists")
	reqVals, present := e.req.Context.lookup(c.Key)
	if present == Unknown {
		e.unknowns[c.Key] = true
		return Unknown
	}
	if op == "Null" {
		out := False
		for _, v := range c.Values {
			want := strings.EqualFold(v, "true") // "true": the key must be absent
			out = or(out, triOf(want == (present == False)))
		}
		return out
	}
	o, ok := operators[op]
	base, negated := o.fn, o.negated
	if !ok {
		e.unknowns["operator "+c.Operator] = true
		return Unknown
	}
	if present == False {
		switch {
		case ifExists:
			return True
		case set == "ForAllValues":
			return True
		case set == "ForAnyValue":
			return False
		case negated:
			return True
		}
		return False
	}
	matchOne := func(rv string) Tri {
		out := False
		for _, pv := range c.Values {
			x, st := e.expand(pv)
			switch st {
			case Unknown:
				out = or(out, Unknown)
			case True:
				out = or(out, triOf(base(rv, x)))
			}
		}
		return out
	}
	switch set {
	case "ForAllValues":
		out := True
		for _, rv := range reqVals {
			m := matchOne(rv)
			if negated {
				m = not(m)
			}
			out = and(out, m)
		}
		return out
	case "ForAnyValue":
		out := False
		for _, rv := range reqVals {
			m := matchOne(rv)
			if negated {
				m = not(m)
			}
			out = or(out, m)
		}
		return out
	}
	m := False
	for _, rv := range reqVals {
		m = or(m, matchOne(rv))
	}
	if negated {
		return not(m)
	}
	return m
}

type matcher func(req, pol string) bool

// operators maps each condition operator to its positive matcher and whether
// it is negated.
var operators = map[string]struct {
	fn      matcher
	negated bool
}{}

func init() {
	pos := map[string]matcher{
		"StringEquals":             func(r, p string) bool { return r == p },
		"StringEqualsIgnoreCase":   strings.EqualFold,
		"StringLike":               globMatch2,
		"NumericEquals":            numeric(func(a, b float64) bool { return a == b }),
		"NumericLessThan":          numeric(func(a, b float64) bool { return a < b }),
		"NumericLessThanEquals":    numeric(func(a, b float64) bool { return a <= b }),
		"NumericGreaterThan":       numeric(func(a, b float64) bool { return a > b }),
		"NumericGreaterThanEquals": numeric(func(a, b float64) bool { return a >= b }),
		"DateEquals":               date(func(a, b time.Time) bool { return a.Equal(b) }),
		"DateLessThan":             date(func(a, b time.Time) bool { return a.Before(b) }),
		"DateLessThanEquals":       date(func(a, b time.Time) bool { return !a.After(b) }),
		"DateGreaterThan":          date(func(a, b time.Time) bool { return a.After(b) }),
		"DateGreaterThanEquals":    date(func(a, b time.Time) bool { return !a.Before(b) }),
		"Bool":                     strings.EqualFold,
		"BinaryEquals":             func(r, p string) bool { return r == p },
		"IpAddress":                ipIn,
		"ArnEquals":                arnLike,
		"ArnLike":                  arnLike,
	}
	neg := map[string]string{
		"StringNotEquals": "StringEquals", "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
		"StringNotLike": "StringLike", "NumericNotEquals": "NumericEquals", "DateNotEquals": "DateEquals",
		"NotIpAddress": "IpAddress", "ArnNotEquals": "ArnEquals", "ArnNotLike": "ArnLike",
	}
	for k, f := range pos {
		operators[k] = struct {
			fn      matcher
			negated bool
		}{f, false}
	}
	for k, base := range neg {
		operators[k] = struct {
			fn      matcher
			negated bool
		}{pos[base], true}
	}
}

func globMatch2(r, p string) bool { return globMatch(p, r) }

func numeric(cmp func(a, b float64) bool) matcher {
	return func(r, p string) bool {
		a, err1 := strconv.ParseFloat(r, 64)
		b, err2 := strconv.ParseFloat(p, 64)
		if err1 != nil || err2 != nil || math.IsNaN(a) || math.IsNaN(b) {
			return false
		}
		return cmp(a, b)
	}
}

func parseDate(s string) (time.Time, bool) {
	for _, l := range []string{time.RFC3339, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04Z", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return time.Unix(n, 0).UTC(), true
	}
	return time.Time{}, false
}

func date(cmp func(a, b time.Time) bool) matcher {
	return func(r, p string) bool {
		a, ok1 := parseDate(r)
		b, ok2 := parseDate(p)
		return ok1 && ok2 && cmp(a, b)
	}
}

func ipIn(r, p string) bool {
	addr, err := netip.ParseAddr(r)
	if err != nil {
		return false
	}
	if pre, err := netip.ParsePrefix(p); err == nil {
		return pre.Contains(addr)
	}
	if a, err := netip.ParseAddr(p); err == nil {
		return a == addr
	}
	return false
}

// arnLike matches an ARN pattern segment by segment (partition, service,
// region, account, resource); wildcards do not cross segment boundaries
// except inside the resource part.
func arnLike(r, p string) bool {
	rp := strings.SplitN(r, ":", 6)
	pp := strings.SplitN(p, ":", 6)
	if len(rp) != 6 || len(pp) != 6 {
		return globMatch(p, r)
	}
	for i := range pp {
		if !globMatch(pp[i], rp[i]) {
			return false
		}
	}
	return true
}
