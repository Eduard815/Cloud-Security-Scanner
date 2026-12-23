// Package auth handles API tokens, browser sessions and CSRF. Tokens are
// random 256-bit values; only their SHA-256 is stored. Browser sessions use
// HttpOnly SameSite=Strict cookies and a double-submit CSRF token.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"cloud-security-scanner/internal/store"
)

// Cookie names.
const (
	SessionCookie = "cspm_session"
	CSRFCookie    = "cspm_csrf"
	CSRFHeader    = "X-CSRF-Token"
)

// NewToken returns a random token with a recognizable prefix.
func NewToken(prefix string) string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(b[:])
}

// Hash returns the stored form of a token.
func Hash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// TokenStore resolves token hashes.
type TokenStore interface {
	LookupToken(ctx context.Context, hash string, now time.Time) (store.Principal, error)
}

// Sessions signs session cookies with a key generated at process start, so a
// restart invalidates every browser session.
type Sessions struct {
	key    []byte
	ttl    time.Duration
	secure bool
}

// NewSessions creates a signer. secure sets the Secure cookie flag (use behind TLS).
func NewSessions(ttl time.Duration, secure bool) *Sessions {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic(err)
	}
	return &Sessions{key: k, ttl: ttl, secure: secure}
}

// Issue sets the session and CSRF cookies for a principal identified by its token hash.
func (s *Sessions) Issue(w http.ResponseWriter, tokenHash string, now time.Time) string {
	exp := now.Add(s.ttl).Unix()
	payload := tokenHash + "." + itoa(exp)
	sig := s.sign(payload)
	csrf := NewToken("csrf")
	// Secure is on when CSPM_SECURE_COOKIES=true (TLS); the default deployment is loopback HTTP.
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: payload + "." + sig, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: int(s.ttl.Seconds())}) //nolint:gosec // see above
	// The CSRF cookie must be readable by the UI (double-submit pattern), so it is not HttpOnly.
	http.SetCookie(w, &http.Cookie{Name: CSRFCookie, Value: csrf, Path: "/", HttpOnly: false, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: int(s.ttl.Seconds())}) //nolint:gosec // see above
	return csrf
}

// Clear removes the cookies.
func (s *Sessions) Clear(w http.ResponseWriter) {
	for _, n := range []string{SessionCookie, CSRFCookie} {
		http.SetCookie(w, &http.Cookie{Name: n, Value: "", Path: "/", MaxAge: -1, HttpOnly: n == SessionCookie, SameSite: http.SameSiteStrictMode, Secure: s.secure}) //nolint:gosec // expiring cookies
	}
}

func (s *Sessions) sign(payload string) string {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// ErrUnauthenticated is a 401.
var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticate resolves the caller from a bearer token or a session cookie.
// viaCookie tells the caller that CSRF must be checked on writes.
func (s *Sessions) Authenticate(r *http.Request, ts TokenStore, now time.Time) (store.Principal, bool, error) {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
		if tok == "" || len(tok) > 256 {
			return store.Principal{}, false, ErrUnauthenticated
		}
		p, err := ts.LookupToken(r.Context(), Hash(tok), now)
		if err != nil {
			return store.Principal{}, false, ErrUnauthenticated
		}
		return p, false, nil
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return store.Principal{}, false, ErrUnauthenticated
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 {
		return store.Principal{}, false, ErrUnauthenticated
	}
	payload := parts[0] + "." + parts[1]
	if !hmac.Equal([]byte(s.sign(payload)), []byte(parts[2])) {
		return store.Principal{}, false, ErrUnauthenticated
	}
	if exp := atoi(parts[1]); exp == 0 || now.Unix() > exp {
		return store.Principal{}, false, ErrUnauthenticated
	}
	p, err := ts.LookupToken(r.Context(), parts[0], now)
	if err != nil {
		return store.Principal{}, false, ErrUnauthenticated
	}
	return p, true, nil
}

// CheckCSRF verifies the double-submit token for cookie-authenticated writes.
func CheckCSRF(r *http.Request) bool {
	c, err := r.Cookie(CSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	h := r.Header.Get(CSRFHeader)
	return h != "" && subtle.ConstantTimeCompare([]byte(h), []byte(c.Value)) == 1
}

// WriteTokenFile stores a generated token for the local operator (0600).
func WriteTokenFile(path, token string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(token+"\n"), 0o600)
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func atoi(s string) int64 {
	var n int64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int64(c-'0')
	}
	return n
}
