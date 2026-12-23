//go:build live

// Live smoke test: read-only SDK calls against an owned sandbox account.
// It runs only with -tags live and explicit environment variables, from the
// manual "live-smoke" workflow or a developer machine with a read-only profile.
// It never writes to the cloud.
package integration

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	awscol "cloud-security-scanner/internal/collect/aws"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

func TestLiveReadOnlyCollection(t *testing.T) {
	account := os.Getenv("CSPM_LIVE_ACCOUNT_ID")
	regions := strings.Split(os.Getenv("CSPM_LIVE_REGIONS"), ",")
	if account == "" || regions[0] == "" {
		t.Skip("CSPM_LIVE_ACCOUNT_ID / CSPM_LIVE_REGIONS not set: LIVE_NOT_VALIDATED")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	f, err := awscol.LoadSDK(ctx, os.Getenv("CSPM_AWS_PROFILE"), regions[0])
	if err != nil {
		t.Fatal(err)
	}
	c := awscol.New(f)
	if _, err := c.VerifyIdentity(ctx, account); err != nil {
		t.Fatalf("identity check: %v", err)
	}
	sink := &awscol.SliceSink{}
	cov, err := c.Collect(ctx, awscol.Scope{AccountID: account, Regions: regions}, sink)
	if err != nil {
		t.Fatal(err)
	}
	n := normalize.New()
	for _, r := range sink.Records {
		if _, _, err := n.Normalize(r); err != nil {
			t.Errorf("record %s does not normalize: %v", r.Type, err)
		}
	}
	for _, e := range cov {
		t.Logf("coverage %-16s %-14s %-9s pages=%d items=%d code=%s", e.Collector, e.Region, e.Status, e.Pages, e.Count, e.ErrorCode)
		if e.Status == domain.CoverageDenied {
			t.Logf("missing permission for %s: see docs/aws-coverage.md", e.Collector)
		}
	}
	if len(cov) == 0 {
		t.Fatal("no coverage reported")
	}
}
