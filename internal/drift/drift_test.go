package drift

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
	"cloud-security-scanner/internal/policy"
)

type pairFile struct {
	AccountID string `json:"account_id"`
	Region    string `json:"region"`
	Pairs     []struct {
		CaseID       string             `json:"case_id"`
		Confirmation *Confirmation      `json:"confirmation"`
		Baseline     []domain.RawRecord `json:"baseline"`
		Observed     []domain.RawRecord `json:"observed"`
		Coverage     domain.Coverage    `json:"coverage"`
		Operator     []Mapping          `json:"operator_mappings"`
		ExpectedMode string             `json:"expected_mode"`
		Expected     []struct {
			TFAddress  string `json:"tf_address"`
			LiveKey    string `json:"live_key"`
			FieldPath  string `json:"field_path"`
			State      State  `json:"state"`
			Replace    bool   `json:"replace"`
			VerifiedBy string `json:"verified_by"`
			Reason     string `json:"reason"`
		} `json:"expected"`
	} `json:"pairs"`
}

func norm(t *testing.T, recs []domain.RawRecord) []domain.Resource {
	t.Helper()
	n := normalize.New()
	var out []domain.Resource
	for _, r := range recs {
		res, _, err := n.Normalize(r)
		if err != nil {
			t.Fatalf("normalize %s: %v", r.NativeID, err)
		}
		out = append(out, res)
	}
	return out
}

// LoadPairs is shared with the benchmark command.
func loadPairs(t *testing.T) pairFile {
	b, err := os.ReadFile(filepath.Join("..", "..", "lab", "fixtures", "drift", "pairs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pf pairFile
	if err := json.Unmarshal(b, &pf); err != nil {
		t.Fatal(err)
	}
	return pf
}

func TestLabelledDriftPairs(t *testing.T) {
	pf := loadPairs(t)
	if len(pf.Pairs) < 12 {
		t.Fatalf("SPEC requires at least 12 labelled pairs, got %d", len(pf.Pairs))
	}
	for _, p := range pf.Pairs {
		t.Run(p.CaseID, func(t *testing.T) {
			res, err := Compare(context.Background(),
				Baseline{Resources: norm(t, p.Baseline), Confirmation: p.Confirmation, Region: pf.Region},
				Observed{AccountID: pf.AccountID, Resources: norm(t, p.Observed), Coverage: p.Coverage}, p.Operator)
			if err != nil {
				t.Fatal(err)
			}
			if res.Mode != p.ExpectedMode {
				t.Errorf("mode: want %s got %s", p.ExpectedMode, res.Mode)
			}
			for _, e := range p.Expected {
				found := false
				for _, d := range res.Diffs {
					if (e.TFAddress == "" || d.TFAddress == e.TFAddress) && (e.LiveKey == "" || d.LiveKey == e.LiveKey) && d.FieldPath == e.FieldPath {
						found = true
						if d.State != e.State {
							t.Errorf("%s%s %s: want %s got %s (%s)", e.TFAddress, e.LiveKey, e.FieldPath, e.State, d.State, d.Reason)
						}
						if e.Replace && !d.Replace {
							t.Errorf("replace flag missing")
						}
						if e.VerifiedBy != "" && d.VerifiedBy != e.VerifiedBy {
							t.Errorf("verified_by: want %s got %s", e.VerifiedBy, d.VerifiedBy)
						}
						if e.Reason != "" && d.Reason != e.Reason {
							t.Errorf("reason: want %s got %s", e.Reason, d.Reason)
						}
						break
					}
				}
				if !found {
					t.Errorf("expected diff not produced: %+v; got %+v", e, res.Diffs)
				}
			}
		})
	}
}

func TestDriftRuleOnlyForConfirmedBaseline(t *testing.T) {
	eng, err := policy.NewDefault(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := eng.Policy("DRIFT-01")
	for mode, want := range map[string]domain.Status{ModeDrift: domain.StatusFail, ModeIntentVsLive: domain.StatusNotApplicable} {
		res := Result{Mode: mode, Diffs: []Diff{{TFAddress: "a", LiveKey: "b", FieldPath: "versioning.status", State: Different, SecurityRelevant: true}}}
		rs := FieldResources(res)
		if len(rs) != 1 {
			t.Fatal("one field resource expected")
		}
		if got := eng.EvaluatePolicy(context.Background(), p, rs[0], nil); got.Status != want {
			t.Errorf("%s: want %s got %s", mode, want, got.Status)
		}
	}
}
