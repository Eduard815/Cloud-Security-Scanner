package config

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
)

// Process holds runtime configuration read from the environment. Secrets are
// read from files (or env injected at runtime), never from the API.
type Process struct {
	DatabaseURL       string
	Listen            string
	MetricsListen     string
	AllowRemote       bool
	UIOrigin          string
	SecureCookies     bool
	Neo4jURL          string
	Neo4jUser         string
	Neo4jPasswordFile string
	BaselineFile      string
	AWSProfile        string
	AWSHomeRegion     string
	GitHubAppID       int64
	GitHubInstall     int64
	GitHubKeyFile     string
	AllowedRepos      []string
	RepoWorktrees     map[string]string // owner/name -> local clone path
	RetentionDays     int
	TokenFile         string
	OperatorToken     string
	ViewerToken       string
	MCPToken          string
	WorkerID          string
	WorkerSlots       int
}

// FromEnv reads CSPM_* variables with safe defaults (loopback only).
func FromEnv() (*Process, error) {
	p := &Process{
		DatabaseURL:       os.Getenv("CSPM_DATABASE_URL"),
		Listen:            env("CSPM_LISTEN", "127.0.0.1:8080"),
		MetricsListen:     env("CSPM_METRICS_LISTEN", "127.0.0.1:9090"),
		AllowRemote:       os.Getenv("CSPM_ALLOW_REMOTE") == "true",
		UIOrigin:          os.Getenv("CSPM_UI_ORIGIN"),
		SecureCookies:     os.Getenv("CSPM_SECURE_COOKIES") == "true",
		Neo4jURL:          os.Getenv("CSPM_NEO4J_URL"),
		Neo4jUser:         env("CSPM_NEO4J_USER", "neo4j"),
		Neo4jPasswordFile: os.Getenv("CSPM_NEO4J_PASSWORD_FILE"),
		BaselineFile:      os.Getenv("CSPM_BASELINE_FILE"),
		AWSProfile:        os.Getenv("CSPM_AWS_PROFILE"),
		AWSHomeRegion:     env("CSPM_AWS_HOME_REGION", "eu-central-1"),
		GitHubKeyFile:     os.Getenv("CSPM_GITHUB_APP_KEY_FILE"),
		AllowedRepos:      split(os.Getenv("CSPM_ALLOWED_REPOS")),
		RepoWorktrees:     map[string]string{},
		RetentionDays:     envInt("CSPM_RETENTION_DAYS", 30),
		TokenFile:         env("CSPM_TOKEN_FILE", ".cspm/operator-token"),
		OperatorToken:     os.Getenv("CSPM_OPERATOR_TOKEN"),
		ViewerToken:       os.Getenv("CSPM_VIEWER_TOKEN"),
		MCPToken:          os.Getenv("CSPM_MCP_TOKEN"),
		WorkerID:          env("CSPM_WORKER_ID", hostname()),
		WorkerSlots:       envInt("CSPM_WORKER_SLOTS", 2),
	}
	p.GitHubAppID = int64(envInt("CSPM_GITHUB_APP_ID", 0))
	p.GitHubInstall = int64(envInt("CSPM_GITHUB_INSTALLATION_ID", 0))
	for _, kv := range split(os.Getenv("CSPM_REPOS")) {
		k, v, ok := strings.Cut(kv, "=")
		if ok && k != "" && v != "" {
			p.RepoWorktrees[k] = v
		}
	}
	if p.DatabaseURL == "" {
		return nil, errors.New("CSPM_DATABASE_URL is required")
	}
	if err := p.CheckListen(p.Listen); err != nil {
		return nil, err
	}
	return p, nil
}

// CheckListen refuses non-loopback addresses unless remote access is enabled.
func (p *Process) CheckListen(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if p.AllowRemote {
		return nil
	}
	ip := net.ParseIP(host)
	if host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return nil
	}
	return errors.New("refusing to listen on a non-loopback address without CSPM_ALLOW_REMOTE=true (authentication is always required)")
}

// Neo4jPassword reads the password from its file.
func (p *Process) Neo4jPassword() (string, error) {
	if p.Neo4jPasswordFile == "" {
		return "", errors.New("CSPM_NEO4J_PASSWORD_FILE not set")
	}
	b, err := os.ReadFile(p.Neo4jPasswordFile)
	return strings.TrimSpace(string(b)), err
}

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envInt(k string, d int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil {
		return v
	}
	return d
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "worker"
	}
	return h
}
