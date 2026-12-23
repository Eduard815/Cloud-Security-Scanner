package api

// Unit tests of the HTTP layer (routing, auth, CSRF, limits, envelopes) with a
// fake token store. Database-backed endpoints are tested in tests/integration
// against a real PostgreSQL.

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"cloud-security-scanner/internal/auth"
	"cloud-security-scanner/internal/config"
	"cloud-security-scanner/internal/contract"
	"cloud-security-scanner/internal/service"
	"cloud-security-scanner/internal/store"
)

type fakeTokens map[string]store.Principal

func (f fakeTokens) LookupToken(_ context.Context, hash string, _ time.Time) (store.Principal, error) {
	p, ok := f[hash]
	if !ok {
		return store.Principal{}, store.ErrNotFound
	}
	return p, nil
}

const opTok, viewTok, mcpTok = "op-token-1234567890", "viewer-token-1234567890", "mcp-token-1234567890"

func newServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	s := &Server{
		Svc: &service.Service{Proc: &config.Process{}},
		Tokens: fakeTokens{
			auth.Hash(opTok):   {WorkspaceID: store.DefaultWorkspace, Role: "operator", Name: "op", TokenID: "1"},
			auth.Hash(viewTok): {WorkspaceID: store.DefaultWorkspace, Role: "viewer", Name: "v", TokenID: "2"},
			auth.Hash(mcpTok):  {WorkspaceID: store.DefaultWorkspace, Role: "mcp", Name: "m", TokenID: "3"},
		},
		Sessions: auth.NewSessions(time.Hour, false),
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return s, s.Routes()
}

func spec(t *testing.T) *contract.Spec {
	t.Helper()
	sp, err := contract.Load(filepath.Join("..", "..", "api", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func do(h http.Handler, method, path, token string, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEveryRouteIsDocumentedAndViceVersa(t *testing.T) {
	_, h := newServer(t)
	var routes []string
	err := chi.Walk(h.(chi.Routes), func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		route = strings.TrimSuffix(route, "/")
		if strings.Contains(route, "/*") {
			return nil
		}
		routes = append(routes, method+" "+route)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(routes)
	documented := spec(t).Operations()
	if strings.Join(routes, "\n") != strings.Join(documented, "\n") {
		t.Fatalf("routes and OpenAPI differ\nrouter:\n%s\n\nopenapi:\n%s", strings.Join(routes, "\n"), strings.Join(documented, "\n"))
	}
}

func TestUnauthenticatedAndMCPTokensRejected(t *testing.T) {
	_, h := newServer(t)
	sp := spec(t)
	for _, tok := range []string{"", "wrong-token", mcpTok} {
		rec := do(h, "GET", "/api/v1/me", tok, "", nil)
		if rec.Code != 401 {
			t.Fatalf("token %q: want 401 got %d", tok, rec.Code)
		}
		if err := sp.Validate("GET", "/api/v1/me", 401, rec.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
	}
	rec := do(h, "GET", "/api/v1/me", opTok, "", nil)
	if rec.Code != 200 {
		t.Fatalf("operator: %d", rec.Code)
	}
	if err := sp.Validate("GET", "/api/v1/me", 200, rec.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestViewerCannotWrite(t *testing.T) {
	_, h := newServer(t)
	rec := do(h, "POST", "/api/v1/sources", viewTok, `{"name":"x","provider":"aws","mode":"LIVE","scope":{}}`, nil)
	if rec.Code != 403 {
		t.Fatalf("viewer write: want 403 got %d %s", rec.Code, rec.Body.String())
	}
	if err := spec(t).Validate("POST", "/api/v1/sources", 403, rec.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
}

func TestCookieSessionNeedsCSRFForWrites(t *testing.T) {
	_, h := newServer(t)
	login := do(h, "POST", "/api/v1/session", "", `{"token":"`+opTok+`"}`, nil)
	if login.Code != 200 {
		t.Fatalf("login: %d %s", login.Code, login.Body.String())
	}
	if err := spec(t).Validate("POST", "/api/v1/session", 200, login.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	var session, csrf *http.Cookie
	for _, c := range login.Result().Cookies() {
		switch c.Name {
		case auth.SessionCookie:
			session = c
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
				t.Fatal("session cookie must be HttpOnly and SameSite=Strict")
			}
		case auth.CSRFCookie:
			csrf = c
		}
	}
	if session == nil || csrf == nil {
		t.Fatal("cookies not set")
	}
	write := func(withCSRF bool) int {
		req := httptest.NewRequest("POST", "/api/v1/scans/00000000-0000-0000-0000-000000000000/cancel", nil)
		req.AddCookie(session)
		req.AddCookie(csrf)
		if withCSRF {
			req.Header.Set(auth.CSRFHeader, csrf.Value)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := write(false); code != 403 {
		t.Fatalf("write without CSRF: want 403 got %d", code)
	}
	req := httptest.NewRequest("GET", "/api/v1/me", nil)
	req.AddCookie(session)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("cookie read: %d", rec.Code)
	}
	tampered := *session
	tampered.Value = strings.Replace(session.Value, ".", "x.", 1)
	req = httptest.NewRequest("GET", "/api/v1/me", nil)
	req.AddCookie(&tampered)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("tampered cookie: %d", rec.Code)
	}
}

func TestLimitsAndEnvelopes(t *testing.T) {
	_, h := newServer(t)
	sp := spec(t)
	req := httptest.NewRequest("POST", "/api/v1/imports/terraform?repository=r&workspace=w", bytes.NewReader([]byte("{}")))
	req.Header.Set("Authorization", "Bearer "+opTok)
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = 26 << 20
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 413 {
		t.Fatalf("oversized import: want 413 got %d", rec.Code)
	}
	if err := sp.Validate("POST", "/api/v1/imports/terraform", 413, rec.Body.Bytes()); err != nil {
		t.Fatal(err)
	}
	rec = do(h, "POST", "/api/v1/sources", opTok, `{"name": `, nil)
	if rec.Code != 400 {
		t.Fatalf("bad JSON: want 400 got %d", rec.Code)
	}
	rec = do(h, "GET", "/api/v1/nope", opTok, "", nil)
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"request_id"`) {
		t.Fatalf("unknown route: %d %s", rec.Code, rec.Body.String())
	}
	rec = do(h, "GET", "/api/v1/scans/not-a-uuid", opTok, "", nil)
	if rec.Code != 404 {
		t.Fatalf("invalid id: %d", rec.Code)
	}
	for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Cache-Control": "no-store"} {
		if rec.Header().Get(k) != v {
			t.Errorf("header %s = %q", k, rec.Header().Get(k))
		}
	}
	rec = do(h, "GET", "/api/v1/scans", opTok, "", map[string]string{"X-Request-Id": "bad id with spaces"})
	if strings.Contains(rec.Header().Get("X-Request-Id"), " ") {
		t.Fatal("unsafe request ids must be replaced")
	}
}

func TestLoginRateLimited(t *testing.T) {
	_, h := newServer(t)
	codes := map[int]int{}
	for i := 0; i < 8; i++ {
		codes[do(h, "POST", "/api/v1/session", "", `{"token":"wrong"}`, nil).Code]++
	}
	if codes[429] == 0 {
		t.Fatalf("login attempts must be rate limited: %v", codes)
	}
}

func TestCORSOnlyForConfiguredOrigin(t *testing.T) {
	s, _ := newServer(t)
	s.UIOrigin = "http://localhost:3000"
	h := s.Routes()
	rec := do(h, "GET", "/healthz", "", "", map[string]string{"Origin": "http://evil.example"})
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("foreign origin must not be allowed")
	}
	rec = do(h, "GET", "/healthz", "", "", map[string]string{"Origin": "http://localhost:3000"})
	if rec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
		t.Fatal("configured origin must be allowed")
	}
}
