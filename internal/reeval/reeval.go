// Package reeval re-evaluates a remediation on fresh Terraform plans of the code
// before and after the patch (SPEC §12: "plan nou și reevaluare"). Both plans come
// from the restricted runner of package remediate, so the comparison is between two
// real plans of the same code, not between a fixture and a plan.
package reeval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/policy"
	"cloud-security-scanner/internal/remediate"
	"cloud-security-scanner/internal/scan"
)

// workspace keys the resources of both plans the same way.
const workspace = "reevaluation"

// Func returns a remediate.ValidateOptions.Reevaluate function for a proposal on
// the root module at worktree. If the original code cannot be planned in the
// runner, the error wraps remediate.ErrPlanUnavailable (step SKIPPED); if only the
// patched code fails to plan, the patch broke something (step FAIL).
func Func(opts remediate.ValidateOptions, eng *policy.Engine, base *config.Baseline, worktree string,
	files []remediate.FileChange, addr, policyID string, now time.Time) func(context.Context) (bool, []string, error) {
	return func(ctx context.Context) (bool, []string, error) {
		beforeJSON, err := remediate.PlanJSON(ctx, opts, worktree, nil)
		if err != nil {
			if errors.Is(err, remediate.ErrPlanUnavailable) {
				return false, nil, err
			}
			return false, nil, fmt.Errorf("%w: the original code does not plan without cloud access: %w", remediate.ErrPlanUnavailable, err)
		}
		afterJSON, err := remediate.PlanJSON(ctx, opts, worktree, files)
		if err != nil {
			return false, nil, fmt.Errorf("the patched code does not plan: %w", err)
		}
		before, err := ScanPlan(ctx, eng, base, beforeJSON, now)
		if err != nil {
			return false, nil, fmt.Errorf("scan of the original plan: %w", err)
		}
		after, err := ScanPlan(ctx, eng, base, afterJSON, now)
		if err != nil {
			return false, nil, fmt.Errorf("scan of the new plan: %w", err)
		}
		pass, regressions := scan.Reevaluate(before, after, domain.TerraformKey(workspace, addr), policyID)
		return pass, regressions, nil
	}
}

// ScanPlan runs the scanner on a Terraform plan JSON held in memory.
func ScanPlan(ctx context.Context, eng *policy.Engine, base *config.Baseline, plan []byte, now time.Time) (*scan.Result, error) {
	loaded, err := fixture.Load(bytes.NewReader(plan), workspace, now)
	if err != nil {
		return nil, err
	}
	return scan.New(eng).Run(ctx, scan.Input{Workspace: workspace, SnapshotID: "reevaluation-" + loaded.InputHash[:12], Provider: loaded.Provider,
		Scope: loaded.Scope, Records: loaded.Records, Coverage: loaded.Coverage, Baseline: base, Now: now})
}
