// Unit tests on plain error values (no database): how the worker records a
// finished job attempt and which failures it retries. The database side of
// lease expiry and fencing is covered by tests/integration
// (TestLeaseExpiryFencesTheOldWorker).
package worker

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"cloud-security-scanner/internal/redact"
	"cloud-security-scanner/internal/store"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name     string
		err      error
		stopping bool
		want     outcome
	}{
		{"success", nil, false, outcomeDone},
		{"success while stopping", nil, true, outcomeDone},
		{"lease lost", fmt.Errorf("stage snapshot: %w", store.ErrLeaseLost), false, outcomeLeaseLost},
		{"lease lost wins over shutdown", fmt.Errorf("publish: %w", store.ErrLeaseLost), true, outcomeLeaseLost},
		{"shutdown interrupts a scan: not a failure", fmt.Errorf("collect: %w", context.Canceled), true, outcomeShutdown},
		{"cancel requested while stopping: left to the next attempt", fmt.Errorf("phase: %w", store.ErrCancelled), true, outcomeShutdown},
		{"cancel requested", fmt.Errorf("phase: %w", store.ErrCancelled), false, outcomeCancelled},
		{"job deadline", fmt.Errorf("evaluate: %w", context.DeadlineExceeded), false, outcomeFailed},
		{"plain failure", errors.New(`unknown job kind "x"`), false, outcomeFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := classify(c.err, c.stopping); got != c.want {
				t.Fatalf("classify(%v, stopping=%v) = %d, want %d", c.err, c.stopping, got, c.want)
			}
		})
	}
}

func TestRetryable(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{redact.NewSafe("AWS_CONFIG_FAILED", "could not load AWS SDK configuration", true, nil), true},
		{fmt.Errorf("graph: %w", redact.NewSafe("DEMO_SCOPE_MISMATCH", "scope mismatch", false, nil)), false},
		{fmt.Errorf("collect: %w", context.DeadlineExceeded), true},
		{errors.New("dial tcp 127.0.0.1:5432: connection refused"), true},
		{errors.New("policy bundle invalid"), false},
	}
	for _, c := range cases {
		if got := retryable(c.err); got != c.want {
			t.Errorf("retryable(%v) = %v, want %v", c.err, got, c.want)
		}
	}
}
