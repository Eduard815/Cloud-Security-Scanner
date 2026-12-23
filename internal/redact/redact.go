// Package redact removes secrets from strings, errors, logs and exported data.
// Redaction is allow-list first: callers keep only known-safe fields, and this
// package is the second line of defence for values that may embed secrets.
package redact

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"unicode"
)

// Mask replaces a detected secret.
const Mask = "[REDACTED]"

var secretPatterns = []*regexp.Regexp{
	regexp.MustCompile(`\b(A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}\b`),          // AWS access key ids
	regexp.MustCompile(`(?i)aws_?secret_?access_?key\s*[:=]\s*\S+`),                                      // inline AWS secrets
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)`), // PEM keys
	regexp.MustCompile(`\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`),                                     // GitHub tokens
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{40,}\b`),                                               // GitHub fine-grained tokens
	regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`),                                               // Slack tokens
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`),                                         // bearer tokens
	regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key)\s*[:=]\s*["']?[^\s"',;]{4,}`),
	regexp.MustCompile(`(?i)://[^/\s:@]+:[^/\s@]+@`),                                        // credentials in URLs
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`), // JWTs
}

// String masks every secret pattern found in s.
func String(s string) string {
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, Mask)
	}
	return s
}

// ContainsSecret reports whether s matches any secret pattern.
func ContainsSecret(s string) bool {
	for _, re := range secretPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Truncate limits s to max runes, appending an ellipsis marker when cut.
func Truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// Name sanitizes a display name: removes control characters, masks secrets, bounds length.
func Name(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return Truncate(String(s), 256)
}

// Value deep-copies v, masking secrets in every string and bounding depth.
func Value(v any) any { return value(v, 0) }

func value(v any, depth int) any {
	if depth > 32 {
		return nil
	}
	switch t := v.(type) {
	case string:
		return Truncate(String(t), 4096)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if SensitiveKey(k) {
				out[k] = Mask
				continue
			}
			out[k] = value(x, depth+1)
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, x := range t {
			out = append(out, value(x, depth+1))
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, x := range t {
			out[i] = Truncate(String(x), 4096)
		}
		return out
	default:
		return v
	}
}

var sensitiveKeys = []string{"password", "passwd", "secret", "token", "private_key", "privatekey",
	"authorization", "cookie", "credential", "access_key", "session_key", "user_data", "api_key", "apikey"}

// SensitiveKey reports whether an attribute or log key name suggests a secret.
func SensitiveKey(k string) bool {
	l := strings.ToLower(k)
	for _, s := range sensitiveKeys {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// SafeError is an error whose message is safe to show to users and store.
type SafeError struct {
	Code      string
	Message   string
	Retryable bool
	cause     error
}

func (e *SafeError) Error() string { return e.Code + ": " + e.Message }
func (e *SafeError) Unwrap() error { return e.cause }

// NewSafe wraps cause with a safe code and message.
func NewSafe(code, msg string, retryable bool, cause error) *SafeError {
	return &SafeError{Code: code, Message: msg, Retryable: retryable, cause: cause}
}

// ErrorCode returns a safe code for err: the SafeError code, an API error code
// exposed through ErrorCode(), or "INTERNAL".
func ErrorCode(err error) string {
	if err == nil {
		return ""
	}
	var se *SafeError
	if errors.As(err, &se) {
		return se.Code
	}
	var ac interface{ ErrorCode() string }
	if errors.As(err, &ac) {
		return sanitizeCode(ac.ErrorCode())
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DEADLINE_EXCEEDED"
	}
	if errors.Is(err, context.Canceled) {
		return "CANCELLED"
	}
	return "INTERNAL"
}

// ErrorMessage returns a message safe for users: SafeError text or a generic one.
func ErrorMessage(err error) string {
	if err == nil {
		return ""
	}
	var se *SafeError
	if errors.As(err, &se) {
		return String(se.Message)
	}
	return "internal error; see server logs with the request id"
}

func sanitizeCode(c string) string {
	c = strings.Map(func(r rune) rune {
		if r == '_' || r == '.' || unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, c)
	return Truncate(c, 64)
}

// SlogReplace is a slog ReplaceAttr that drops sensitive keys and masks secrets in strings.
func SlogReplace(_ []string, a slog.Attr) slog.Attr {
	if SensitiveKey(a.Key) || a.Key == "body" || a.Key == "plan" {
		return slog.String(a.Key, Mask)
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, String(a.Value.String()))
	case slog.KindAny:
		if err, ok := a.Value.Any().(error); ok {
			return slog.String(a.Key, String(err.Error()))
		}
	}
	return a
}
