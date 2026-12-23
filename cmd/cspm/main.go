// Command cspm is the scanner CLI. Offline commands (scan, catalog, eval, drift,
// remediate, bench) need no database and no cloud access.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	var err error
	switch args[0] {
	case "scan":
		err = cmdScan(ctx, args[1:], stdout)
	case "catalog":
		err = cmdCatalog(ctx, args[1:], stdout)
	case "eval":
		err = cmdEval(ctx, args[1:], stdout)
	case "paths":
		err = cmdPaths(ctx, args[1:], stdout)
	case "labels":
		err = cmdLabels(ctx, args[1:], stdout)
	case "drift":
		err = cmdDrift(ctx, args[1:], stdout)
	case "remediate":
		err = cmdRemediate(ctx, args[1:], stdout)
	case "bench":
		err = cmdBench(ctx, args[1:], stdout)
	case "generate":
		err = cmdGenerate(ctx, args[1:], stdout)
	case "remote":
		err = cmdRemote(ctx, args[1:], stdout)
	case "doctor":
		err = cmdDoctor(ctx, args[1:], stdout)
	case "bootstrap":
		err = cmdBootstrap(ctx, args[1:], stdout)
	case "seed-demo":
		err = cmdSeedDemo(ctx, args[1:], stdout)
	case "version":
		fmt.Fprintln(stdout, "cspm", version)
	case "help", "-h", "--help":
		usage(stdout)
	default:
		usage(stderr)
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func usage(w io.Writer) {
	fmt.Fprint(w, `cspm - defensive cloud security posture scanner (offline-first)

Offline commands (no database, no cloud):
  cspm scan --fixture FILE [--baseline FILE] [--workspace W] [--at RFC3339] [--format json|summary] [--out FILE]
  cspm scan --manifests DIR [--workspace W] ...                      Kubernetes YAML manifests (E1)
  cspm scan --azure-subscriptions ID[,ID] [--azure-resource-groups RG,...] ...   Azure Resource Graph (E2, LIVE_NOT_VALIDATED)
  cspm catalog [--format table|json]
  cspm eval --set lab/expected/eval-set-v1.json [--out FILE]        precision/recall on the frozen set
  cspm paths --golden lab/fixtures/paths                             golden checks on labelled graphs
  cspm labels --labels FILE --root DIR [--out FILE]                  Kubernetes manifests vs labels written before the run (E1)
  cspm labels --labels FILE --kube-context CTX --namespaces NS,...   the same labels against a live cluster (read-only)
  cspm drift --baseline-plan PLAN --observed FIXTURE --mapping FILE [--confirmed-commit SHA]
  cspm remediate propose --plan PLAN --dir HCL_DIR --finding RESOURCE_KEY:POLICY_ID [--template ID]
  cspm generate --resources N --seed S --out FILE                    synthetic aws-collection fixture
  cspm bench --sizes 1000,5000,20000 --runs 5 --seed 42 --out benchmarks/perf.json

Read-only live command (no database):
  cspm scan --kube-context CTX --namespaces NS[,NS] [--kubeconfig FILE]   Kubernetes list/get only (E1)

Commands against the local API (token from CSPM_API_TOKEN):
  cspm remote scan --source ID [--import ID] | status SCAN_ID | findings SCAN_ID

Setup:
  cspm doctor                                   check local tools (offline work needs only Go)
  cspm bootstrap --dir infra/compose            create .env (0600) and secrets/ (0700) for Compose (random, never overwritten)
  cspm seed-demo                                create a DEMO source and start a scan through the API

  cspm version
`)
}
