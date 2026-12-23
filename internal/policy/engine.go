// Package policy embeds OPA and evaluates the fixed Rego bundle. Each rule is
// compiled once into a PreparedEvalQuery; built-ins with external I/O or
// non-determinism are removed from the capabilities; every evaluation has a
// deadline; a missing or malformed result is ERROR, never PASS.
package policy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/policies"
)

// Policy is one compiled rule with its catalog metadata (from METADATA annotations).
type Policy struct {
	ID                    string          `json:"policy_id"`
	Version               int             `json:"version"`
	Severity              domain.Severity `json:"severity"`
	Title                 string          `json:"title"`
	Description           string          `json:"description"`
	Level                 string          `json:"level"`
	ApplicableTypes       []string        `json:"applicable_types"`
	RemediationTemplateID string          `json:"remediation_template_id,omitempty"`
	Recommendation        string          `json:"recommendation"`
	CoverageRule          bool            `json:"coverage_rule"`
	Package               string          `json:"package"`
	File                  string          `json:"file"`
	query                 rego.PreparedEvalQuery
}

// Applies reports whether the policy accepts the resource type.
func (p *Policy) Applies(typ string) bool {
	for _, t := range p.ApplicableTypes {
		if t == typ {
			return true
		}
	}
	return false
}

// Options bound evaluation.
type Options struct {
	Timeout       time.Duration // per evaluation
	MaxInputBytes int
}

// DefaultOptions are conservative for a laptop.
var DefaultOptions = Options{Timeout: 500 * time.Millisecond, MaxInputBytes: 512 << 10}

// Engine evaluates resources against the bundle. Safe for concurrent use.
type Engine struct {
	policies   []*Policy
	byType     map[string][]*Policy
	bundleHash string
	opts       Options
}

// removedBuiltins have external I/O or non-deterministic output.
var removedBuiltins = map[string]bool{
	"http.send": true, "net.lookup_ip_addr": true, "opa.runtime": true,
	"rand.intn": true, "time.now_ns": true, "uuid.rfc4122": true, "trace": true,
}

// Capabilities returns the restricted OPA capabilities used for every rule.
func Capabilities() *ast.Capabilities {
	c := ast.CapabilitiesForThisVersion()
	kept := c.Builtins[:0]
	for _, b := range c.Builtins {
		if !removedBuiltins[b.Name] {
			kept = append(kept, b)
		}
	}
	c.Builtins = kept
	c.AllowNet = []string{}
	return c
}

// NewDefault compiles the embedded bundle.
func NewDefault(ctx context.Context) (*Engine, error) {
	return New(ctx, policies.Bundle, ".", DefaultOptions)
}

// New compiles every rule found under root in fsys. Files under a "lib"
// directory are shared libraries included in every rule's compilation.
func New(ctx context.Context, fsys fs.FS, root string, opts Options) (*Engine, error) {
	if opts.Timeout <= 0 {
		opts = DefaultOptions
	}
	type file struct{ name, src string }
	var libs, rules []file
	h := sha256.New()
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".rego") || strings.HasSuffix(p, "_test.rego") {
			return nil
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		h.Write([]byte(p))
		h.Write([]byte{0})
		h.Write(b)
		h.Write([]byte{0})
		if strings.Contains(path.Dir(p), "lib") {
			libs = append(libs, file{p, string(b)})
		} else {
			rules = append(rules, file{p, string(b)})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("read bundle: %w", err)
	}
	if len(rules) == 0 {
		return nil, errors.New("policy bundle is empty")
	}
	e := &Engine{byType: map[string][]*Policy{}, bundleHash: hex.EncodeToString(h.Sum(nil)), opts: opts}
	caps := Capabilities()
	seen := map[string]string{}
	for _, rf := range rules {
		mod, err := ast.ParseModuleWithOpts(rf.name, rf.src, ast.ParserOptions{ProcessAnnotation: true, RegoVersion: ast.RegoV1})
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", rf.name, err)
		}
		p, err := metadata(mod, rf.name)
		if err != nil {
			return nil, err
		}
		if prev, dup := seen[p.ID]; dup {
			return nil, fmt.Errorf("duplicate policy id %s in %s and %s", p.ID, prev, rf.name)
		}
		seen[p.ID] = rf.name
		opts := []func(*rego.Rego){
			rego.Query("result := data." + p.Package + ".result; fields := [f | some f in data." + p.Package + ".fields]"),
			rego.Module(rf.name, rf.src),
			rego.Capabilities(caps),
			rego.StrictBuiltinErrors(true),
			rego.SetRegoVersion(ast.RegoV1),
		}
		for _, lf := range libs {
			opts = append(opts, rego.Module(lf.name, lf.src))
		}
		pq, err := rego.New(opts...).PrepareForEval(ctx)
		if err != nil {
			return nil, fmt.Errorf("compile %s: %w", rf.name, err)
		}
		p.query = pq
		e.policies = append(e.policies, p)
	}
	sort.Slice(e.policies, func(i, j int) bool { return e.policies[i].ID < e.policies[j].ID })
	for _, p := range e.policies {
		for _, t := range p.ApplicableTypes {
			e.byType[t] = append(e.byType[t], p)
		}
	}
	return e, nil
}

func metadata(mod *ast.Module, file string) (*Policy, error) {
	pkg := strings.TrimPrefix(mod.Package.Path.String(), "data.")
	for _, a := range mod.Annotations {
		if a.Scope != "package" || a.Custom == nil {
			continue
		}
		p := &Policy{Package: pkg, File: file, Title: a.Title, Description: a.Description}
		p.ID, _ = a.Custom["policy_id"].(string)
		switch v := a.Custom["version"].(type) {
		case int:
			p.Version = v
		case float64:
			p.Version = int(v)
		case json.Number:
			n, _ := v.Int64()
			p.Version = int(n)
		}
		sev, _ := a.Custom["severity"].(string)
		s, err := domain.ParseSeverity(sev)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		p.Severity = s
		p.Level, _ = a.Custom["level"].(string)
		p.RemediationTemplateID, _ = a.Custom["remediation_template_id"].(string)
		p.Recommendation, _ = a.Custom["recommendation"].(string)
		p.CoverageRule, _ = a.Custom["coverage_rule"].(bool)
		if types, ok := a.Custom["applicable_types"].([]any); ok {
			for _, t := range types {
				if s, ok := t.(string); ok {
					p.ApplicableTypes = append(p.ApplicableTypes, s)
				}
			}
		}
		if p.ID == "" || p.Version < 1 || len(p.ApplicableTypes) == 0 || p.Title == "" {
			return nil, fmt.Errorf("%s: incomplete METADATA (policy_id, version, title, applicable_types required)", file)
		}
		return p, nil
	}
	return nil, fmt.Errorf("%s: missing package METADATA annotation", file)
}

// Policies returns the compiled policies sorted by id.
func (e *Engine) Policies() []*Policy { return append([]*Policy(nil), e.policies...) }

// Policy returns one policy by id.
func (e *Engine) Policy(id string) (*Policy, bool) {
	for _, p := range e.policies {
		if p.ID == id {
			return p, true
		}
	}
	return nil, false
}

// BundleHash identifies the exact bundle content.
func (e *Engine) BundleHash() string { return e.bundleHash }

// Version is the policy version recorded on scans.
func (e *Engine) Version() string { return "bundle-" + e.bundleHash[:12] }

// ForType returns the policies applicable to a resource type.
func (e *Engine) ForType(typ string) []*Policy { return e.byType[typ] }

// Input builds the policy input contract (SPEC §8).
func Input(r domain.Resource, context map[string]any) map[string]any {
	states := make(map[string]any, len(r.FieldStates))
	for k, v := range r.FieldStates {
		states[k] = string(v)
	}
	if context == nil {
		context = map[string]any{}
	}
	return map[string]any{
		"schema_version": domain.SchemaVersion,
		"resource": map[string]any{
			"key": r.Key, "type": r.Type, "provider": r.Provider, "region": r.Region,
			"name": r.Name, "attributes": r.Attributes,
		},
		"context":      context,
		"field_states": states,
	}
}

// ErrInputTooLarge is reported as an ERROR evaluation.
var ErrInputTooLarge = errors.New("policy input exceeds limit")

// Evaluate runs every applicable policy on the resource (SPEC §4 contract).
func (e *Engine) Evaluate(ctx context.Context, r domain.Resource, context map[string]any) ([]domain.Evaluation, error) {
	pols := e.byType[r.Type]
	if len(pols) == 0 {
		return nil, nil
	}
	value, err := e.parsedInput(r, context)
	out := make([]domain.Evaluation, 0, len(pols))
	for _, p := range pols {
		if err != nil {
			out = append(out, errorEval(p, r, "INPUT_REJECTED"))
			continue
		}
		out = append(out, e.eval(ctx, p, r, value))
	}
	return out, nil
}

// EvaluatePolicy runs one policy. A type the policy does not accept is NOT_APPLICABLE.
func (e *Engine) EvaluatePolicy(ctx context.Context, p *Policy, r domain.Resource, context map[string]any) domain.Evaluation {
	if !p.Applies(r.Type) {
		ev := base(p, r)
		ev.Status = domain.StatusNotApplicable
		ev.ReasonCode = "TYPE_NOT_APPLICABLE"
		return ev
	}
	value, err := e.parsedInput(r, context)
	if err != nil {
		return errorEval(p, r, "INPUT_REJECTED")
	}
	return e.eval(ctx, p, r, value)
}

func (e *Engine) parsedInput(r domain.Resource, context map[string]any) (ast.Value, error) {
	in := Input(r, context)
	b, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	if len(b) > e.opts.MaxInputBytes {
		return nil, ErrInputTooLarge
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return nil, err
	}
	return ast.InterfaceToValue(generic)
}

func (e *Engine) eval(ctx context.Context, p *Policy, r domain.Resource, input ast.Value) domain.Evaluation {
	ctx, cancel := context.WithTimeout(ctx, e.opts.Timeout)
	defer cancel()
	rs, err := p.query.Eval(ctx, rego.EvalParsedInput(input))
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return errorEval(p, r, "EVAL_TIMEOUT")
		}
		return errorEval(p, r, "EVAL_ERROR")
	}
	if len(rs) == 0 {
		return errorEval(p, r, "NO_RESULT")
	}
	if len(rs) > 1 {
		return errorEval(p, r, "MULTIPLE_RESULTS")
	}
	obj, ok := rs[0].Bindings["result"].(map[string]any)
	if !ok {
		return errorEval(p, r, "INVALID_RESULT")
	}
	status, _ := obj["status"].(string)
	reason, _ := obj["reason_code"].(string)
	if !domain.Status(status).Valid() || reason == "" {
		return errorEval(p, r, "INVALID_RESULT")
	}
	ev := base(p, r)
	ev.Status = domain.Status(status)
	ev.ReasonCode = reason
	if m, ok := obj["evidence"].(map[string]any); ok {
		ev.Evidence = m
	}
	ev.MissingFields = stringList(obj["fields"])
	ev.Fields = stringList(rs[0].Bindings["fields"])
	return ev
}

func stringList(v any) []string {
	l, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func base(p *Policy, r domain.Resource) domain.Evaluation {
	return domain.Evaluation{
		PolicyID: p.ID, PolicyVersion: p.Version, ResourceKey: r.Key, ResourceType: r.Type,
		Severity: p.Severity, RemediationTemplateID: p.RemediationTemplateID, CoverageRule: p.CoverageRule,
	}
}

func errorEval(p *Policy, r domain.Resource, reason string) domain.Evaluation {
	ev := base(p, r)
	ev.Status = domain.StatusError
	ev.ReasonCode = reason
	return ev
}
