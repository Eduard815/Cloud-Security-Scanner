// Package score computes priorities (SPEC §10). Missing inputs give an interval,
// never zero; the formula and version are returned with every score.
package score

import "cloud-security-scanner/internal/domain"

// Version of the scoring formulas.
const Version = "score-v1"

// FindingFormula is shown in the UI next to the factors.
const FindingFormula = "P = min(100, 15*S + 10*E + 8*C + 4*G)"

// PathFormula is shown next to path priorities.
const PathFormula = "P = clamp(0, 100, max(P_finding on path) + 10*sensitive_destination - 5*inferred_relations)"

// Finding scores one finding. S is exact; E (0-2), C (0-2) and G (0-1) may be intervals.
func Finding(sev domain.Severity, e, c, g domain.Int) domain.ScoreRange {
	s := sev.Weight()
	lo := 15*s + 10*e.Min + 8*c.Min + 4*g.Min
	hi := 15*s + 10*e.Max + 8*c.Max + 4*g.Max
	return domain.ScoreRange{
		Min: min(100, lo), Max: min(100, hi),
		Factors: map[string]domain.Int{"S": domain.Exact(s), "E": e, "C": c, "G": g},
		Formula: FindingFormula, Version: Version,
	}
}

// Path scores a potential path from the highest finding priority on its nodes.
func Path(maxFinding domain.ScoreRange, sensitiveDestination bool, inferred int) domain.ScoreRange {
	bonus := 0
	if sensitiveDestination {
		bonus = 10
	}
	lo := clamp(maxFinding.Min + bonus - 5*inferred)
	hi := clamp(maxFinding.Max + bonus - 5*inferred)
	return domain.ScoreRange{
		Min: lo, Max: hi,
		Factors: map[string]domain.Int{
			"max_finding": {Min: maxFinding.Min, Max: maxFinding.Max, Known: maxFinding.Min == maxFinding.Max},
			"sensitive":   domain.Exact(bonus / 10),
			"inferred":    domain.Exact(inferred),
		},
		Formula: PathFormula, Version: Version,
	}
}

// Criticality maps a declared criticality to C; undeclared gives the full interval.
func Criticality(declared string) domain.Int {
	switch declared {
	case "critical":
		return domain.Exact(2)
	case "high":
		return domain.Exact(1)
	case "medium", "low":
		return domain.Exact(0)
	}
	return domain.Range(0, 2)
}

// MaxRange returns the element-wise maximum of score ranges.
func MaxRange(rs ...domain.ScoreRange) domain.ScoreRange {
	out := domain.ScoreRange{}
	for _, r := range rs {
		if r.Min > out.Min {
			out.Min = r.Min
		}
		if r.Max > out.Max {
			out.Max = r.Max
		}
	}
	return out
}

func clamp(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
