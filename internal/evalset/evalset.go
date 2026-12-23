// Package evalset runs the frozen labelled evaluation set and computes the
// metrics of SPEC §17: TP = expected FAIL and detected FAIL; FP = expected PASS,
// detected FAIL; FN = expected FAIL not detected (UNKNOWN and ERROR on an
// expected FAIL count as FN). A zero denominator gives N/A. Coverage rules
// (IAM-06, COVER-01) are reported but excluded from precision/recall.
package evalset

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/scan"
)

// Case is one labelled case.
type Case struct {
	CaseID           string           `json:"case_id"`
	Source           string           `json:"source"`
	Type             string           `json:"type"`
	PolicyID         string           `json:"policy_id"`
	PolicyVersion    int              `json:"policy_version"`
	ExpectedStatus   domain.Status    `json:"expected_status"`
	Reason           string           `json:"reason"`
	EvidencePaths    []string         `json:"evidence_paths"`
	CoverageRule     bool             `json:"coverage_rule"`
	ContextOverrides map[string]any   `json:"context_overrides"`
	Record           domain.RawRecord `json:"record"`
}

// Set is the frozen file.
type Set struct {
	Version  string   `json:"version"`
	Frozen   bool     `json:"frozen"`
	Seed     int64    `json:"seed"`
	Excluded []string `json:"excluded_from_metrics"`
	Cases    []Case   `json:"cases"`
}

// Load reads the set and verifies its recorded hash (frozen set).
func Load(path string) (*Set, string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	hash := hex.EncodeToString(sum[:])
	want, err := os.ReadFile(strings.TrimSuffix(path, ".json") + ".sha256")
	if err == nil {
		if f := strings.Fields(string(want)); len(f) > 0 && f[0] != hash {
			return nil, hash, fmt.Errorf("evaluation set %s changed after freezing (hash %s, recorded %s)", path, hash[:12], f[0][:12])
		}
	}
	var s Set
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, hash, err
	}
	return &s, hash, nil
}

// Metrics of a group of cases.
type Metrics struct {
	Cases     int      `json:"cases"`
	TP        int      `json:"tp"`
	FP        int      `json:"fp"`
	FN        int      `json:"fn"`
	Precision *float64 `json:"precision"`
	Recall    *float64 `json:"recall"`
	F1        *float64 `json:"f1"`
	Agreement int      `json:"status_agreement"`
}

func (m *Metrics) finish() {
	if d := m.TP + m.FP; d > 0 {
		v := float64(m.TP) / float64(d)
		m.Precision = &v
	}
	if d := m.TP + m.FN; d > 0 {
		v := float64(m.TP) / float64(d)
		m.Recall = &v
	}
	if m.Precision != nil && m.Recall != nil && *m.Precision+*m.Recall > 0 {
		v := 2 * *m.Precision * *m.Recall / (*m.Precision + *m.Recall)
		m.F1 = &v
	}
}

// Mismatch is a case where the scanner disagreed with the label.
type Mismatch struct {
	CaseID   string        `json:"case_id"`
	PolicyID string        `json:"policy_id"`
	Expected domain.Status `json:"expected"`
	Got      domain.Status `json:"got"`
	Reason   string        `json:"reason"`
	Code     string        `json:"reason_code"`
}

// Report is the evaluation output.
type Report struct {
	SetVersion      string                    `json:"set_version"`
	SetHash         string                    `json:"set_sha256"`
	PolicyBundle    string                    `json:"policy_bundle"`
	Overall         Metrics                   `json:"overall"`
	PerRule         map[string]*Metrics       `json:"per_rule"`
	Confusion       map[string]map[string]int `json:"confusion_matrix"`
	CoverageRules   map[string]*Metrics       `json:"coverage_rules_excluded"`
	Mismatches      []Mismatch                `json:"mismatches"`
	CasesByExpected map[string]int            `json:"cases_by_expected_status"`
	// Stale lists cases labelled for another major version of their rule: a frozen set
	// is never relabelled, so they are reported and left out of the metrics.
	Stale []string `json:"stale_cases"`
}

// Run evaluates every case through the real normalizer and policy engine.
func Run(ctx context.Context, set *Set, hash string, eng *policy.Engine, base *config.Baseline) (*Report, error) {
	n := normalize.New()
	rep := &Report{SetVersion: set.Version, SetHash: hash, PolicyBundle: eng.Version(), PerRule: map[string]*Metrics{},
		Confusion: map[string]map[string]int{}, CoverageRules: map[string]*Metrics{}, CasesByExpected: map[string]int{}, Mismatches: []Mismatch{}, Stale: []string{}}
	for _, s := range domain.AllStatuses {
		rep.Confusion[string(s)] = map[string]int{}
	}
	for _, c := range set.Cases {
		p, ok := eng.Policy(c.PolicyID)
		if !ok {
			return nil, fmt.Errorf("case %s: unknown policy %s", c.CaseID, c.PolicyID)
		}
		if c.PolicyVersion != 0 && c.PolicyVersion != p.Version {
			rep.Stale = append(rep.Stale, fmt.Sprintf("%s (%s v%d labelled, v%d evaluated)", c.CaseID, c.PolicyID, c.PolicyVersion, p.Version))
			continue
		}
		r, _, err := n.Normalize(c.Record)
		got := domain.StatusError
		code := "NORMALIZE_ERROR"
		if err == nil {
			in := scan.Input{Provider: c.Record.Provider, Scope: c.Record.ScopeID, Baseline: base}
			ctxv := scan.Context(in, r, base.Declare(r), nil, false)
			for k, v := range c.ContextOverrides {
				ctxv[k] = v
			}
			ev := eng.EvaluatePolicy(ctx, p, r, ctxv)
			got, code = ev.Status, ev.ReasonCode
		}
		rep.CasesByExpected[string(c.ExpectedStatus)]++
		rep.Confusion[string(c.ExpectedStatus)][string(got)]++
		group := rep.PerRule
		if c.CoverageRule {
			group = rep.CoverageRules
		}
		m := group[c.PolicyID]
		if m == nil {
			m = &Metrics{}
			group[c.PolicyID] = m
		}
		tally(m, c.ExpectedStatus, got)
		if !c.CoverageRule {
			tally(&rep.Overall, c.ExpectedStatus, got)
		}
		if got != c.ExpectedStatus {
			rep.Mismatches = append(rep.Mismatches, Mismatch{CaseID: c.CaseID, PolicyID: c.PolicyID, Expected: c.ExpectedStatus, Got: got, Reason: c.Reason, Code: code})
		}
	}
	rep.Overall.finish()
	for _, m := range rep.PerRule {
		m.finish()
	}
	for _, m := range rep.CoverageRules {
		m.finish()
	}
	sort.Slice(rep.Mismatches, func(i, j int) bool { return rep.Mismatches[i].CaseID < rep.Mismatches[j].CaseID })
	return rep, nil
}

func tally(m *Metrics, exp, got domain.Status) {
	m.Cases++
	if exp == got {
		m.Agreement++
	}
	switch {
	case exp == domain.StatusFail && got == domain.StatusFail:
		m.TP++
	case exp == domain.StatusPass && got == domain.StatusFail:
		m.FP++
	case exp == domain.StatusFail && got != domain.StatusFail:
		m.FN++
	}
}

// Markdown renders the report.
func (r *Report) Markdown() string {
	var b strings.Builder
	f := func(p *float64) string {
		if p == nil {
			return "N/A"
		}
		return fmt.Sprintf("%.3f", *p)
	}
	fmt.Fprintf(&b, "# Evaluation %s\n\nSet sha256 `%s`, policy bundle `%s`.\n\n", r.SetVersion, r.SetHash, r.PolicyBundle)
	o := r.Overall
	fmt.Fprintf(&b, "Overall (coverage rules excluded): cases %d, TP %d, FP %d, FN %d, precision %s, recall %s, F1 %s, status agreement %d/%d.\n\n",
		o.Cases, o.TP, o.FP, o.FN, f(o.Precision), f(o.Recall), f(o.F1), o.Agreement, o.Cases)
	b.WriteString("## Confusion matrix (rows: expected, columns: detected)\n\n| expected \\ detected |")
	for _, s := range domain.AllStatuses {
		b.WriteString(" " + string(s) + " |")
	}
	b.WriteString("\n|---|")
	for range domain.AllStatuses {
		b.WriteString("---|")
	}
	b.WriteString("\n")
	for _, e := range domain.AllStatuses {
		fmt.Fprintf(&b, "| %s |", e)
		for _, g := range domain.AllStatuses {
			fmt.Fprintf(&b, " %d |", r.Confusion[string(e)][string(g)])
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Per rule\n\n| rule | cases | TP | FP | FN | precision | recall | F1 | agreement |\n|---|---|---|---|---|---|---|---|---|\n")
	ids := make([]string, 0, len(r.PerRule))
	for id := range r.PerRule {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		m := r.PerRule[id]
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %s | %s | %s | %d/%d |\n", id, m.Cases, m.TP, m.FP, m.FN, f(m.Precision), f(m.Recall), f(m.F1), m.Agreement, m.Cases)
	}
	b.WriteString("\nCoverage evaluations (excluded from precision/recall): ")
	for id, m := range r.CoverageRules {
		fmt.Fprintf(&b, "%s agreement %d/%d. ", id, m.Agreement, m.Cases)
	}
	if len(r.Stale) > 0 {
		sort.Strings(r.Stale)
		fmt.Fprintf(&b, "\n\nStale cases (labelled for another version of their rule, excluded from the metrics): %d — %s.", len(r.Stale), strings.Join(r.Stale, ", "))
	}
	b.WriteString("\n\n## Mismatches\n\n")
	if len(r.Mismatches) == 0 {
		b.WriteString("None.\n")
	}
	for _, m := range r.Mismatches {
		fmt.Fprintf(&b, "- %s %s: expected %s, detected %s (%s) — %s\n", m.CaseID, m.PolicyID, m.Expected, m.Got, m.Code, m.Reason)
	}
	return b.String()
}
