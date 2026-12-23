package scan

import (
	"sort"

	"cloud-security-scanner/internal/domain"
)

// Reevaluate compares the scan of a plan before a remediation with the scan of a
// fresh plan after it: the target policy must PASS on the target resource, and no
// finding may appear that was not there before (regressions, "POLICY resource").
func Reevaluate(before, after *Result, targetKey, policyID string) (targetPass bool, regressions []string) {
	for _, e := range after.Evaluations {
		if e.ResourceKey == targetKey && e.PolicyID == policyID {
			targetPass = e.Status == domain.StatusPass
		}
	}
	old := map[string]bool{}
	for _, f := range before.Findings {
		old[f.Fingerprint] = true
	}
	for _, f := range after.Findings {
		if !old[f.Fingerprint] {
			regressions = append(regressions, f.PolicyID+" "+f.ResourceKey)
		}
	}
	sort.Strings(regressions)
	return targetPass, regressions
}
