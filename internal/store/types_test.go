package store

import (
	"strings"
	"testing"
	"time"
)

// Pure helpers only; the PostgreSQL implementation is covered by tests/integration.

func TestIDs(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id := NewID()
		if !ValidID(id) || seen[id] || id[14] != '4' {
			t.Fatalf("bad id %s", id)
		}
		seen[id] = true
	}
	for _, bad := range []string{"", "not-a-uuid", strings.ToUpper(NewID()), "00000000-0000-0000-0000-00000000000g", "' OR 1=1 --"} {
		if ValidID(bad) {
			t.Errorf("%q must be invalid", bad)
		}
	}
}

func TestCursorRoundTripAndRejection(t *testing.T) {
	c := cursor{S: "k", N: 42, T: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
	got, err := decodeCursor(encodeCursor(c))
	if err != nil || got.S != c.S || got.N != c.N || !got.T.Equal(c.T) {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	for _, bad := range []string{"%%%", "eyJ", strings.Repeat("A", 4000)} {
		if _, err := decodeCursor(bad); err == nil {
			t.Errorf("cursor %q must be rejected", bad[:min(len(bad), 10)])
		}
	}
	if clampLimit(0) != 50 || clampLimit(1000) != 100 || clampLimit(7) != 7 {
		t.Fatal("limit clamp")
	}
	if escapeLike(`a%b_c\`) != `a\%b\_c\\` {
		t.Fatal("LIKE escaping")
	}
}

func TestPrincipalRoles(t *testing.T) {
	if (Principal{Role: "viewer"}).CanWrite() || (Principal{Role: "mcp"}).CanWrite() || !(Principal{Role: "operator"}).CanWrite() {
		t.Fatal("only operators write")
	}
}

func TestQualifiedColumns(t *testing.T) {
	got := qualified("id, fingerprint,\n\tpriority_max", "f")
	if got != "f.id, f.fingerprint, f.priority_max" {
		t.Fatalf("%q", got)
	}
}
