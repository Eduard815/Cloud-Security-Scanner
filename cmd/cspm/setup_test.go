package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// Compose bind-mounts the secret files with their host mode and the containers read them as
// other users: 0600 files stop the worker and Neo4j on Linux.
func TestBootstrapSecretsReadableByContainers(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	if err := cmdBootstrap(context.Background(), []string{"--dir", dir}, &out); err != nil {
		t.Fatal(err)
	}
	pw, err := os.ReadFile(filepath.Join(dir, "secrets", "neo4j_password"))
	if err != nil || len(pw) == 0 {
		t.Fatalf("password file: %d bytes, %v", len(pw), err)
	}
	auth, err := os.ReadFile(filepath.Join(dir, "secrets", "neo4j_auth"))
	if err != nil || string(auth) != "neo4j/"+string(pw) {
		t.Fatalf("auth file does not match the password file (%v)", err)
	}
	if bytes.Contains(out.Bytes(), pw) {
		t.Error("bootstrap printed a secret")
	}
	if runtime.GOOS == "windows" {
		return // no POSIX modes
	}
	for name, want := range map[string]os.FileMode{
		".env": 0o600, "secrets": 0o700, "secrets/neo4j_password": 0o644, "secrets/neo4j_auth": 0o644,
	} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fi.Mode().Perm(); got != want {
			t.Errorf("%s: mode %o, want %o", name, got, want)
		}
	}
}
