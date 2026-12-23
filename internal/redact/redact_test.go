package redact

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

func TestStringMasksSecrets(t *testing.T) {
	for _, s := range []string{
		"AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----",
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
		"Authorization: Bearer abcdefghijklmnopqrstuvwx",
		"password=hunter2hunter2",
		"https://user:pass@example.com/x",
	} {
		if out := String("x " + s + " y"); strings.Contains(out, s) || !strings.Contains(out, Mask) {
			t.Errorf("not masked: %q -> %q", s, out)
		}
	}
	if String("arn:aws:s3:::bucket") != "arn:aws:s3:::bucket" {
		t.Error("ARNs are not secrets")
	}
}

func TestSlogDropsSensitiveKeys(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{ReplaceAttr: SlogReplace}))
	log.Info("x", "token", "abc", "body", "{plan}", "error", errors.New("password=supersecret1"))
	out := buf.String()
	if strings.Contains(out, "abc") || strings.Contains(out, "{plan}") || strings.Contains(out, "supersecret1") {
		t.Fatalf("leak in log: %s", out)
	}
}

func TestSafeErrors(t *testing.T) {
	e := NewSafe("X_CODE", "safe message", true, errors.New("internal detail arn:aws:iam::1:role/x"))
	if ErrorCode(e) != "X_CODE" || ErrorMessage(e) != "safe message" {
		t.Fatal("safe error round trip")
	}
	if ErrorMessage(errors.New("db password=abc12345")) == "db password=abc12345" {
		t.Fatal("unsafe errors must not be shown")
	}
}
