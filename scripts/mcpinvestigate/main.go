// Command mcpinvestigate runs a scripted incident investigation against the
// read-only cspm MCP server (E1: "a documented investigation that uses MCP").
//
// It starts cmd/mcp over stdio as a real MCP client would (Go SDK, CommandTransport),
// asks the questions an incident responder asks about one Kubernetes workload, and
// writes the transcript (tool, arguments, answer) as Markdown. The playbook is fixed
// code, not a language model: it shows what an agent can learn through MCP and how
// the answers carry their evidence states. Secrets (database password, MCP token)
// are read from the Compose .env file and passed only to the child process.
//
//	go run ./scripts/mcpinvestigate --compose infra/compose/docker-compose.yml \
//	   --context cspm-scanner@cspm-lab --namespace default --kind Deployment --name poor-registry-deployment \
//	   --alert "..." --out docs/investigations/2026-12-15-kind-lab.md
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"cloud-security-scanner/internal/domain"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

type step struct {
	Tool   string
	Args   map[string]any
	Why    string
	Answer map[string]any
	Err    string
}

func run() error {
	compose := flag.String("compose", "", "start the server as the Compose service \"mcp\" (docker compose run --rm -T mcp)")
	envFile := flag.String("env-file", "infra/compose/.env", "with --server: Compose .env holding POSTGRES_PASSWORD and CSPM_MCP_TOKEN")
	server := flag.String("server", "", "or: a local cspm MCP server binary (needs a reachable database)")
	dbHost := flag.String("db", "127.0.0.1:5432", "with --server: PostgreSQL host:port")
	kctx := flag.String("context", "", "kube context of the source (the scope id)")
	ns := flag.String("namespace", "default", "namespace of the alerted workload")
	kind := flag.String("kind", "Deployment", "kind of the alerted workload")
	name := flag.String("name", "", "name of the alerted workload")
	alert := flag.String("alert", "", "alert text that started the investigation")
	out := flag.String("out", "", "write the Markdown transcript here")
	flag.Parse()
	if *kctx == "" || *name == "" || *out == "" {
		return errors.New("--context, --name and --out are required")
	}
	if (*compose == "") == (*server == "") {
		return errors.New("exactly one of --compose or --server is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	var cmd *exec.Cmd
	if *compose != "" {
		// Compose reads the token and the database password from its own .env.
		cmd = exec.CommandContext(ctx, "docker", "compose", "-f", *compose, "--profile", "mcp", "run", "--rm", "-T", "mcp")
	} else {
		env, err := readEnv(*envFile)
		if err != nil {
			return err
		}
		cmd = exec.CommandContext(ctx, *server)
		cmd.Env = append(os.Environ(),
			"CSPM_DATABASE_URL=postgres://cspm:"+env["POSTGRES_PASSWORD"]+"@"+*dbHost+"/cspm?sslmode=disable",
			"CSPM_MCP_TOKEN="+env["CSPM_MCP_TOKEN"])
	}
	cmd.Stderr = os.Stderr
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "cspm-investigation-playbook", Version: "1"}, nil).
		Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		return fmt.Errorf("connect to the MCP server: %w", err)
	}
	defer func() { _ = cs.Close() }()

	tools, err := cs.ListTools(ctx, nil)
	if err != nil {
		return err
	}
	var toolNames []string
	for _, t := range tools.Tools {
		ro := t.Annotations != nil && t.Annotations.ReadOnlyHint
		toolNames = append(toolNames, fmt.Sprintf("`%s` (read-only: %v)", t.Name, ro))
	}

	workload := domain.ResourceKey("kubernetes", *kctx, *ns, "k8s.workload", *kind+"/"+*name)
	nsKey := domain.ResourceKey("kubernetes", *kctx, "global", "k8s.namespace", "Namespace/"+*ns)
	steps := []*step{
		{Tool: "get_coverage", Args: map[string]any{"scope": "k8s."}, Why: "Before trusting any answer: what could the scanner read, and what is unknown?"},
		{Tool: "list_findings", Args: map[string]any{"resource_key": workload}, Why: "Which configuration findings are active on the alerted workload, and since when?"},
		{Tool: "get_config_changes", Args: map[string]any{"resource_key": workload}, Why: "Did its configuration change between the last two complete scans?"},
		{Tool: "get_resource_exposure", Args: map[string]any{"resource_key": workload}, Why: "Is it reachable from outside the cluster according to configuration?"},
		{Tool: "get_potential_paths", Args: map[string]any{"resource_key": workload}, Why: "Does it sit on a potential path towards sensitive data?"},
		{Tool: "list_findings", Args: map[string]any{"resource_key": nsKey}, Why: "Is the namespace isolated (network policy)?"},
	}
	for _, s := range steps {
		res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: s.Tool, Arguments: s.Args})
		if err != nil {
			s.Err = err.Error()
			continue
		}
		var text strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(*mcp.TextContent); ok {
				text.WriteString(tc.Text)
			}
		}
		if res.IsError {
			s.Err = text.String()
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(text.String()), &m); err != nil {
			s.Err = "answer is not JSON: " + err.Error()
			continue
		}
		s.Answer = m
	}
	return os.WriteFile(*out, []byte(render(*alert, workload, toolNames, steps)), 0o600)
}

func readEnv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			out[k] = v
		}
	}
	if out["POSTGRES_PASSWORD"] == "" || out["CSPM_MCP_TOKEN"] == "" {
		return nil, errors.New("POSTGRES_PASSWORD and CSPM_MCP_TOKEN must be set in the env file")
	}
	return out, sc.Err()
}

func render(alert, workload string, tools []string, steps []*step) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Incident investigation through the cspm MCP server\n\n")
	fmt.Fprintf(&b, "Generated %s by `scripts/mcpinvestigate` (a fixed playbook acting as the MCP client; no language model).\n\n",
		time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "**Alert:** %s\n\n**Workload:** `%s`\n\n", alert, workload)
	fmt.Fprintf(&b, "Tools offered by the server: %s. The client never writes: the server has no write tool.\n\n", strings.Join(tools, ", "))
	for i, s := range steps {
		args, _ := json.Marshal(s.Args)
		fmt.Fprintf(&b, "## %d. `%s`\n\n%s\n\nArguments: `%s`\n\n", i+1, s.Tool, s.Why, args)
		if s.Err != "" {
			fmt.Fprintf(&b, "Error: `%s`\n\n", s.Err)
			continue
		}
		ans, _ := json.MarshalIndent(s.Answer, "", "  ")
		lines := strings.Split(string(ans), "\n")
		if len(lines) > 80 {
			lines = append(lines[:80], fmt.Sprintf("… (%d more lines)", len(lines)-80))
		}
		fmt.Fprintf(&b, "```json\n%s\n```\n\n", strings.Join(lines, "\n"))
	}
	b.WriteString("## What the agent can conclude\n\n")
	for _, l := range conclude(steps) {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	b.WriteString("\nEvery statement above comes from configuration evidence with its state; none of it is proof of compromise, effective access or exploitability.\n")
	return b.String()
}

func conclude(steps []*step) []string {
	var out []string
	for _, s := range steps {
		if s.Answer == nil {
			out = append(out, fmt.Sprintf("`%s` gave no answer (%s): treat that area as unknown.", s.Tool, s.Err))
			continue
		}
		switch s.Tool {
		case "get_coverage":
			out = append(out, fmt.Sprintf("Coverage of the Kubernetes collectors is complete: %v (incomplete areas would be unknown, not safe).", s.Answer["complete"]))
		case "list_findings":
			fs, _ := s.Answer["findings"].([]any)
			var ids []string
			for _, x := range fs {
				f, _ := x.(map[string]any)
				ids = append(ids, fmt.Sprintf("%v (%v, %v, %v)", f["policy_id"], f["severity"], f["lifecycle"], f["confidence"]))
			}
			if len(ids) == 0 {
				ids = []string{"none"}
			}
			out = append(out, fmt.Sprintf("Active findings on `%v`: %s.", s.Args["resource_key"], strings.Join(ids, "; ")))
		case "get_config_changes":
			ch, _ := s.Answer["changes"].([]any)
			var fields []string
			for _, x := range ch {
				c, _ := x.(map[string]any)
				fields = append(fields, fmt.Sprint(c["field"]))
			}
			out = append(out, fmt.Sprintf("Configuration between the last two complete scans: %v; changed fields: %s.", s.Answer["status"], strings.Join(fields, ", ")))
		case "get_resource_exposure":
			rels, _ := s.Answer["evidence"].([]any)
			var rs []string
			for _, x := range rels {
				r, _ := x.(map[string]any)
				rs = append(rs, fmt.Sprintf("%v from `%v` (%v)", r["kind"], r["from_key"], r["state"]))
			}
			out = append(out, fmt.Sprintf("Exposure according to configuration: %v (only OBSERVED evidence gives \"yes\"); evidence: %s.", s.Answer["exposed"], orNone(rs)))
		case "get_potential_paths":
			ps, _ := s.Answer["paths"].([]any)
			out = append(out, fmt.Sprintf("Potential paths through the workload: %d (graph %v).", len(ps), s.Answer["graph_state"]))
		}
	}
	return out
}

func orNone(v []string) string {
	if len(v) == 0 {
		return "none"
	}
	return strings.Join(v, "; ")
}
