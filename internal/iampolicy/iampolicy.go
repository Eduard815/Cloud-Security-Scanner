// Package iampolicy reads IAM policy documents and evaluates them (eval.go) with
// the documented AWS decision logic. Results are about policy text, never about
// effective access: callers label them INFERRED or UNKNOWN (SPEC §9).
package iampolicy

import (
	"encoding/json"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Statement is a normalized policy statement.
type Statement struct {
	Sid           string
	Effect        string // Allow | Deny
	Principals    map[string][]string
	NotPrincipals map[string][]string
	AnyPrincipal  bool // "*" or {"AWS":"*"}
	Actions       []string
	NotActions    []string
	Resources     []string
	NotResources  []string
	HasCondition  bool
	ConditionKeys []string
	Conditions    []Condition
}

// Parse decodes a policy document from JSON text (URL-encoded text is accepted,
// as returned by IAM APIs).
func Parse(text string) (map[string]any, error) {
	t := strings.TrimSpace(text)
	if strings.HasPrefix(t, "%7B") || strings.HasPrefix(t, "%7b") {
		if u, err := url.QueryUnescape(t); err == nil {
			t = u
		}
	}
	if t == "" {
		return nil, errors.New("empty policy")
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(t), &doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// Statements normalizes the Statement element (object or array).
func Statements(doc map[string]any) []Statement {
	if doc == nil {
		return nil
	}
	var raw []any
	switch s := doc["Statement"].(type) {
	case []any:
		raw = s
	case map[string]any:
		raw = []any{s}
	}
	out := make([]Statement, 0, len(raw))
	for _, r := range raw {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		st := Statement{
			Effect:       str(m["Effect"]),
			Sid:          str(m["Sid"]),
			Actions:      strs(m["Action"]),
			NotActions:   strs(m["NotAction"]),
			Resources:    strs(m["Resource"]),
			NotResources: strs(m["NotResource"]),
			Principals:   map[string][]string{},
		}
		if c, ok := m["Condition"].(map[string]any); ok && len(c) > 0 {
			st.HasCondition = true
			for op, v := range c {
				if km, ok := v.(map[string]any); ok {
					for k := range km {
						st.ConditionKeys = append(st.ConditionKeys, op+":"+k)
					}
				}
			}
			sort.Strings(st.ConditionKeys)
			st.Conditions = conditions(c)
		}
		if np, ok := m["NotPrincipal"].(map[string]any); ok {
			st.NotPrincipals = map[string][]string{}
			for k, v := range np {
				st.NotPrincipals[k] = strs(v)
			}
		}
		switch p := m["Principal"].(type) {
		case string:
			if p == "*" {
				st.AnyPrincipal = true
			}
		case map[string]any:
			for k, v := range p {
				vals := strs(v)
				st.Principals[k] = vals
				if k == "AWS" {
					for _, x := range vals {
						if x == "*" {
							st.AnyPrincipal = true
						}
					}
				}
			}
		}
		out = append(out, st)
	}
	return out
}

// PublicBucketPolicy reports whether a bucket policy grants access to anyone.
// determinable is false when a public principal is limited by conditions the
// scanner does not evaluate.
func PublicBucketPolicy(doc map[string]any) (public bool, determinable bool) {
	determinable = true
	for _, s := range Statements(doc) {
		if s.Effect != "Allow" || !s.AnyPrincipal {
			continue
		}
		if s.HasCondition {
			determinable = false
			continue
		}
		return true, true
	}
	if !determinable {
		return false, false
	}
	return false, true
}

// GrantsGlobal reports an explicit Allow of "*" on "*" (IAM-01 indicator).
func GrantsGlobal(doc map[string]any) bool {
	for _, s := range Statements(doc) {
		if s.Effect != "Allow" {
			continue
		}
		if contains(s.Actions, "*") && contains(s.Resources, "*") {
			return true
		}
	}
	return false
}

// Match is a textual grant of an action on a resource ARN.
type Match struct {
	State string // INFERRED (plain Allow) or UNKNOWN (conditions/Not* not evaluated)
	Sid   string
}

// Grants checks whether doc textually allows action on arn. Explicit Deny that
// matches unconditionally suppresses the grant. Conditions and NotAction /
// NotResource make the result UNKNOWN rather than INFERRED.
func Grants(doc map[string]any, action, arn string) (Match, bool) {
	return GrantsStatements(Statements(doc), action, arn)
}

// GrantsStatements is Grants on pre-parsed statements.
func GrantsStatements(stmts []Statement, action, arn string) (Match, bool) {
	for _, s := range stmts {
		if s.Effect == "Deny" && !s.HasCondition && len(s.NotActions) == 0 && len(s.NotResources) == 0 &&
			anyMatch(s.Actions, action, ActionMatches) && anyMatch(s.Resources, arn, ResourceMatches) {
			return Match{}, false
		}
	}
	best := Match{}
	found := false
	for _, s := range stmts {
		if s.Effect != "Allow" {
			continue
		}
		actionOK := anyMatch(s.Actions, action, ActionMatches)
		notAction := len(s.NotActions) > 0 && !anyMatch(s.NotActions, action, ActionMatches)
		resOK := anyMatch(s.Resources, arn, ResourceMatches)
		notRes := len(s.NotResources) > 0 && !anyMatch(s.NotResources, arn, ResourceMatches)
		if (!actionOK && !notAction) || (!resOK && !notRes) {
			continue
		}
		state := "INFERRED"
		if s.HasCondition || notAction || notRes {
			state = "UNKNOWN"
		}
		if !found || (best.State == "UNKNOWN" && state == "INFERRED") {
			best = Match{State: state, Sid: s.Sid}
			found = true
		}
	}
	return best, found
}

// ActionMatches compares an IAM action pattern (case-insensitive, * and ?) with an action.
func ActionMatches(pattern, action string) bool {
	return globMatch(strings.ToLower(pattern), strings.ToLower(action))
}

// ResourceMatches compares an ARN pattern (case-sensitive, * and ?) with an ARN.
func ResourceMatches(pattern, arn string) bool { return globMatch(pattern, arn) }

// globMatch implements IAM-style wildcards where * also matches "/" and ":".
func globMatch(p, s string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star != -1:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// TrustedPrincipals returns principals allowed to assume a role, by type.
func TrustedPrincipals(trust map[string]any) []Statement {
	var out []Statement
	for _, s := range Statements(trust) {
		if s.Effect != "Allow" {
			continue
		}
		if anyMatch(s.Actions, "sts:AssumeRole", ActionMatches) ||
			anyMatch(s.Actions, "sts:AssumeRoleWithWebIdentity", ActionMatches) ||
			anyMatch(s.Actions, "sts:AssumeRoleWithSAML", ActionMatches) {
			out = append(out, s)
		}
	}
	return out
}

func anyMatch(patterns []string, v string, fn func(string, string) bool) bool {
	for _, p := range patterns {
		if fn(p, v) {
			return true
		}
	}
	return false
}

// conditions flattens a Condition block in a stable order.
func conditions(c map[string]any) []Condition {
	var out []Condition
	for op, v := range c {
		km, ok := v.(map[string]any)
		if !ok {
			out = append(out, Condition{Operator: op})
			continue
		}
		for k, vals := range km {
			out = append(out, Condition{Operator: op, Key: k, Values: condValues(vals)})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Operator != out[j].Operator {
			return out[i].Operator < out[j].Operator
		}
		return out[i].Key < out[j].Key
	})
	return out
}

// condValues stringifies condition values (strings, booleans and numbers).
func condValues(v any) []string {
	var list []any
	switch t := v.(type) {
	case []any:
		list = t
	default:
		list = []any{t}
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		switch y := x.(type) {
		case string:
			out = append(out, y)
		case bool:
			out = append(out, strconv.FormatBool(y))
		case float64:
			out = append(out, strconv.FormatFloat(y, 'f', -1, 64))
		}
	}
	return out
}

func str(v any) string { s, _ := v.(string); return s }

func strs(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// WellKnownManaged maps AWS-managed policy ARNs to representative statements,
// so attachments of common managed policies can be read without calling IAM.
var WellKnownManaged = map[string]map[string]any{
	"arn:aws:iam::aws:policy/AdministratorAccess":    doc(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`),
	"arn:aws:iam::aws:policy/AmazonS3FullAccess":     doc(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","s3-object-lambda:*"],"Resource":"*"}]}`),
	"arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess": doc(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:Get*","s3:List*","s3:Describe*","s3-object-lambda:Get*","s3-object-lambda:List*"],"Resource":"*"}]}`),
	"arn:aws:iam::aws:policy/PowerUserAccess":        doc(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*","account:*"],"Resource":"*"}]}`),
}

func doc(s string) map[string]any {
	d, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return d
}
