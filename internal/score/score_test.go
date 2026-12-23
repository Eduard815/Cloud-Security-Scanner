package score

import (
	"testing"

	"cloud-security-scanner/internal/domain"
)

func TestFindingFormula(t *testing.T) {
	// High (3), exposed (2), critical (2), corroborated (1): 45+20+16+4 = 85
	got := Finding(domain.SeverityHigh, domain.Exact(2), domain.Exact(2), domain.Exact(1))
	if got.Min != 85 || got.Max != 85 {
		t.Fatalf("want 85, got %+v", got)
	}
	// Critical with every factor at max caps at 100: 60+20+16+4 = 100
	if got := Finding(domain.SeverityCritical, domain.Exact(2), domain.Exact(2), domain.Exact(1)); got.Max != 100 {
		t.Fatalf("cap: %+v", got)
	}
}

func TestMissingInputsGiveIntervalNotZero(t *testing.T) {
	got := Finding(domain.SeverityMedium, domain.Range(0, 2), Criticality(""), domain.Exact(0))
	// 30 + [0,20] + [0,16] + 0
	if got.Min != 30 || got.Max != 66 {
		t.Fatalf("want [30,66], got [%d,%d]", got.Min, got.Max)
	}
	if got.Factors["E"].Known || got.Factors["C"].Known {
		t.Fatal("unknown factors must be flagged")
	}
	if got.Formula == "" || got.Version != Version {
		t.Fatal("formula and version must be reported")
	}
}

func TestPathScore(t *testing.T) {
	f := domain.ScoreRange{Min: 50, Max: 70}
	got := Path(f, true, 2) // +10 -10
	if got.Min != 50 || got.Max != 70 {
		t.Fatalf("got %+v", got)
	}
	if got := Path(domain.ScoreRange{Min: 2, Max: 98}, false, 1); got.Min != 0 || got.Max != 93 {
		t.Fatalf("clamp: %+v", got)
	}
	if got := Path(domain.ScoreRange{Min: 95, Max: 99}, true, 0); got.Max != 100 {
		t.Fatalf("upper clamp: %+v", got)
	}
}

func TestCriticality(t *testing.T) {
	if Criticality("critical") != domain.Exact(2) || Criticality("high") != domain.Exact(1) || Criticality("low") != domain.Exact(0) {
		t.Fatal("criticality mapping")
	}
	if c := Criticality("weird"); c.Known || c.Min != 0 || c.Max != 2 {
		t.Fatal("undeclared must be [0,2]")
	}
}
