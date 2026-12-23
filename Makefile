# Targets required by SPEC M0: doctor bootstrap up down migrate lint test test-integration test-e2e scan-demo bench.
# On Windows without make, run the commands of each target directly (see README).
COMPOSE := docker compose -f infra/compose/docker-compose.yml
GO      := go
GOFILES := ./cmd ./internal ./policies ./lab ./migrations ./tests

EXE := $(if $(filter Windows_NT,$(OS)),.exe,)

.PHONY: doctor bootstrap up up-graph down migrate lint test test-integration test-e2e scan-demo bench eval paths catalog fixtures terraform-mirror lab-repo real-plan lab-tools kind-up kind-down goat-labels eval-ext test-emulator independent

doctor:
	$(GO) run ./cmd/cspm doctor

bootstrap:
	$(GO) run ./cmd/cspm bootstrap --dir infra/compose
	cd web && npm ci --no-audit --no-fund

up: bootstrap
	$(COMPOSE) up -d --build --wait
	@echo "UI http://127.0.0.1:3000 - API http://127.0.0.1:8080 - token: CSPM_OPERATOR_TOKEN in infra/compose/.env"

up-graph: bootstrap
	$(COMPOSE) --profile graph up -d --build --wait

down:
	$(COMPOSE) --profile graph --profile demo down

migrate:
	$(COMPOSE) run --rm migrator

lint:
	@test -z "$(shell gofmt -l $(GOFILES))" || (gofmt -l $(GOFILES); exit 1)
	$(GO) vet ./...
	golangci-lint run
	cd web && npm run check:api && npm run typecheck && npm run lint

test:
	$(GO) test -race -count=1 ./...

test-integration:
	$(GO) test -tags integration -count=1 -v ./tests/integration/...

# The AWS collector against Moto (open-source AWS emulator, container): not live AWS.
test-emulator:
	$(GO) test -tags emulator -count=1 -v ./tests/emulator/

test-e2e:
	cd web && CSPM_E2E_TOKEN=$(shell grep ^CSPM_OPERATOR_TOKEN= infra/compose/.env | cut -d= -f2-) npx playwright test

scan-demo:
	$(GO) run ./cmd/cspm scan --fixture lab/fixtures/aws/demo-account.json --format summary
	$(GO) run ./cmd/cspm scan --fixture lab/fixtures/terraform/golden-web.plan.json --workspace lab/golden-web --format summary

bench:
	$(GO) run ./cmd/cspm bench --sizes 1000,5000,20000 --runs 5 --seed 42 --out benchmarks/results/perf-seed42.json

eval:
	$(GO) run ./cmd/cspm eval --out benchmarks/results/eval-set-v1.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-v2.json --out benchmarks/results/eval-set-v2.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-v3.json --out benchmarks/results/eval-set-v3.json

# E1/E2 frozen sets (labels computed by an independent oracle before the first run).
eval-ext:
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-k8s-v1.json --out benchmarks/results/eval-set-k8s-v1.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-azure-v1.json --out benchmarks/results/eval-set-azure-v1.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-k8s-v2.json --out benchmarks/results/eval-set-k8s-v2.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-k8s-v3.json --out benchmarks/results/eval-set-k8s-v3.json
	$(GO) run ./cmd/cspm eval --set lab/expected/eval-set-azure-v2.json --out benchmarks/results/eval-set-azure-v2.json

# Independent labels (ADR-0011): Checkov's and Kubescape's own test cases, TerraGoat.
# Needs: python3 scripts/fetch_lab_tools.py regolibrary checkov-tests terragoat checkov
independent: catalog
	$(GO) build -o .tools/bin/cspm$(EXE) ./cmd/cspm
	python3 benchmarks/kubescape_testcases.py .tools/external/regolibrary .tools/bin/cspm$(EXE)
	python3 benchmarks/checkov_testcases.py
	python3 benchmarks/terragoat_compare.py labels.json
	python3 benchmarks/terragoat_compare.py labels-v2.json

paths:
	$(GO) run ./cmd/cspm paths --out benchmarks/results/paths-golden.json

catalog:
	$(GO) run ./cmd/cspm catalog --format json > policies/catalog/catalog.json

fixtures:
	python3 policies/tests/make_fixtures.py
	python3 lab/generate/make_plans.py
	python3 lab/generate/make_path_cases.py
	python3 lab/generate/make_drift_pairs.py
	python3 lab/generate/make_aws_fixture.py
	python3 lab/generate/make_azure_fixture.py
	python3 lab/generate/make_ext_eval_sets.py

# Remediation runner: terraform + hashicorp/aws mirror in .tools (verified, never applied).
terraform-mirror:
	python3 scripts/fetch_terraform.py

lab-repo:
	python3 lab/generate/make_lab_repo.py

real-plan: terraform-mirror
	PATH="$(CURDIR)/.tools/terraform/linux:$$PATH" CSPM_TF_PROVIDER_MIRROR="$(CURDIR)/.tools/tf-mirror" python3 lab/generate/make_real_plan.py

# E1 lab: kind v0.27.0, Kubescape v4.0.21 and Kubernetes Goat at a pinned commit (verified, in .tools).
lab-tools:
	python3 scripts/fetch_lab_tools.py

kind-up: lab-tools
	python3 scripts/kind_lab.py up

kind-down:
	python3 scripts/kind_lab.py down

# Kubernetes Goat against the labels written before the first run: manifests, then the live cluster.
goat-labels:
	$(GO) run ./cmd/cspm labels --labels lab/external/kubernetes-goat/labels-v2.json --root .tools/external/kubernetes-goat --strict --out benchmarks/results/goat-labels-offline.json
	$(GO) run ./cmd/cspm labels --labels lab/external/kubernetes-goat/labels-v2.json --kube-context cspm-scanner@cspm-lab --kubeconfig .tools/kube/cspm-scanner.kubeconfig --namespaces default,secure-middleware,big-monolith,kube-system --strict --out benchmarks/results/goat-labels-live.json
