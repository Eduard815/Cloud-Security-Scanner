//go:build integration

package integration

import (
	"context"
	"os"
	"sort"

	"github.com/jackc/pgx/v5/pgxpool"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/drift"
	"cloud-security-scanner/internal/scan"
)

type driftConfirmation = drift.Confirmation

func scanResult() scan.Result {
	return scan.Result{Status: domain.ScanCompleted, Provider: "aws", Scope: "111122223333", PolicyVersion: "it", ScoreVersion: "it"}
}

// execSQL runs raw SQL with a separate pool (tests only; the application never does this).
func execSQL(ctx context.Context, sql string, args ...any) (int64, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return 0, err
	}
	defer pool.Close()
	tag, err := pool.Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}

func readFile(p string) ([]byte, error) { return os.ReadFile(p) }

func sortStrings(s []string) { sort.Strings(s) }
