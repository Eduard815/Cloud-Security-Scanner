package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloud-security-scanner/internal/store"
)

type tokens map[string]store.Principal

func (t tokens) LookupToken(_ context.Context, h string, _ time.Time) (store.Principal, error) {
	if p, ok := t[h]; ok {
		return p, nil
	}
	return store.Principal{}, store.ErrNotFound
}

func TestTokensAreRandomAndHashed(t *testing.T) {
	a, b := NewToken("x"), NewToken("x")
	if a == b || !strings.HasPrefix(a, "x_") || len(a) < 40 {
		t.Fatal("tokens must be random with prefix")
	}
	if Hash(a) == a || len(Hash(a)) != 64 {
		t.Fatal("hash")
	}
}

func TestSessionExpiryAndCSRF(t *testing.T) {
	s := NewSessions(time.Minute, false)
	tok := NewToken("op")
	ts := tokens{Hash(tok): {Role: "operator", Name: "op"}}
	now := time.Now()
	rec := httptest.NewRecorder()
	csrf := s.Issue(rec, Hash(tok), now)
	req := httptest.NewRequest("POST", "/", nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	if _, viaCookie, err := s.Authenticate(req, ts, now); err != nil || !viaCookie {
		t.Fatalf("cookie session: %v", err)
	}
	if _, _, err := s.Authenticate(req, ts, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired session must be rejected")
	}
	if CheckCSRF(req) {
		t.Fatal("missing header must fail CSRF")
	}
	req.Header.Set(CSRFHeader, csrf)
	if !CheckCSRF(req) {
		t.Fatal("matching header must pass CSRF")
	}
	other := NewSessions(time.Minute, false) // a restart rotates the signing key
	if _, _, err := other.Authenticate(req, ts, now); err == nil {
		t.Fatal("sessions signed by another process must be rejected")
	}
	bearer := httptest.NewRequest("GET", "/", nil)
	bearer.Header.Set("Authorization", "Bearer "+tok)
	if p, viaCookie, err := s.Authenticate(bearer, ts, now); err != nil || viaCookie || p.Role != "operator" {
		t.Fatalf("bearer: %v", err)
	}
	bad := httptest.NewRequest("GET", "/", nil)
	bad.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 300))
	if _, _, err := s.Authenticate(bad, ts, now); err == nil {
		t.Fatal("oversized token must be rejected")
	}
	_ = http.StatusOK
}
