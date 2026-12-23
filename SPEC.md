# Cloud Security Scanner

Plan de implementare · 8 decembrie 2026

Go · AWS SDK v2 · Terraform · OPA/Rego · PostgreSQL · Neo4j · Next.js · MCP · Docker

Orele, țintele și limitele din document sunt estimări și ținte, nu rezultate măsurate.

## 1. Ce construiești

Un **CSPM defensiv, local-first**: citește configurația unui cont AWS și planurile Terraform, evaluează reguli de securitate scrise ca cod, corelează rezultatele într-un graf, arată **căi de atac potențiale** spre date sensibile și propune remedieri validate ca pull request. Repository: `cloud-security-scanner`.

- Aceleași reguli pe două surse: planul Terraform (înainte de deploy) și configurația live (după).
- Rezultate cu 5 stări: PASS, FAIL, UNKNOWN, NOT_APPLICABLE, ERROR. Ce nu s-a putut citi nu e considerat sigur.
- Graf de resurse, identități și expunere; căi potențiale cu nivel de încredere și puncte de blocare.
- Drift între codul Terraform aplicat și configurația live.
- Remediere în cod: diff minim, validat și reevaluat, publicat ca PR draft printr-o GitHub App.
- Server MCP doar-citire, prin care un client MCP (de exemplu un agent AI) interoghează scanner-ul.

### Ce nu face

Nu aplică modificări în cloud, nu face merge, nu citește conținutul bucket-urilor, secrete, loguri sau workload-uri, nu scanează conturi străine. O cale potențială nu e prezentată ca acces efectiv sau ca exploatare demonstrată și nu conține pași de atac. Nu revendică certificare CIS.

## 2. Scope și efort

| **Nivel** | **Ore** | **Calendar*** | **Conținut** |
|---|---|---|---|
| **MVP** (M0–M2) | 53–86 | 2–4 săpt. | Import plan Terraform, colector AWS doar-citire, 20 de reguli, inventar, istoric, dashboard, export |
| **V** (M0–M5) | 140–223 | 6–11 săpt. | Plus graf, căi potențiale, scor de risc, drift, 30 de reguli, remediere, GitHub App, server MCP, benchmark, release v1.0 |
| **E1** Kubernetes | 29–51 | 1,5–2,5 săpt. | Colector Kubernetes, reguli proprii, laborator pe clusterul kind |
| **E2** Azure | 20–35 | 1–1,5 săpt. | Inventar Azure delimitat, 8–10 reguli |

* La 20–25 de ore pe săptămână. V e completă fără extensii. Nu începi E înainte ca V să fie gata.

### Reguli de lucru

- Lucrezi etapă cu etapă. Treci mai departe doar când poarta etapei trece; altfel notezi blocajul în `PROGRESS.md`.
- Testele se scriu odată cu codul. Niciun mock prezentat ca integrare reală.
- Implicit lucrezi offline, pe fixture-uri. Cloud-ul real se folosește doar pe contul tău sandbox, doar pentru citire.
- Nicio cifră în README fără o măsurătoare salvată în `benchmarks/`.
- Nu adaugi servicii (Kafka, Redis, Kubernetes ca runtime) doar ca să crească lista de tehnologii. Orice componentă nouă cere un ADR.

## 3. Stack și decizii

| **Strat** | **Tehnologii** |
|---|---|
| **Backend** | Go, net/http + chi, slog; două procese: `api` și `worker`; CLI `cspm` |
| **Surse de date** | AWS SDK for Go v2; Terraform CLI (plan JSON); HCL v2 (`hclwrite`) pentru remediere |
| **Reguli** | OPA / Rego v1, încorporat prin `github.com/open-policy-agent/opa/v1/rego` |
| **Persistență** | PostgreSQL + pgx + goose (sursa de adevăr și coada de joburi); Neo4j + driver Go (proiecția grafului) |
| **Frontend** | Next.js (App Router), TypeScript strict, React, Cytoscape.js, client generat din OpenAPI |
| **Integrări** | GitHub App (REST API); MCP Go SDK (server doar-citire) |
| **Operare** | Docker Compose, Prometheus, Grafana, GitHub Actions |
| **Testare** | go test (cu `-race`), opa test, Testcontainers for Go, Playwright |
| **Securitate CI** | gitleaks, govulncheck, golangci-lint, Trivy, Syft (SBOM), cosign |
| **Extensii** | client-go (Kubernetes), Azure SDK for Go |

### ADR-uri de scris la M0

- Modular monolith Go cu două procese (API și worker); coada de joburi în PostgreSQL, fără Kafka sau Redis.
- PostgreSQL e sursa de adevăr; Neo4j e o proiecție regenerabilă, fără tranzacții distribuite.
- OPA încorporat, fără serviciu separat și fără reguli încărcate de utilizatori.
- AWS single-account, regiuni dintr-o listă permisă; multi-cloud doar după V.
- Remedierea se face doar în cod, prin PR; niciodată în cloud, niciodată automat.
- Versiuni stabile fixate în lockfiles și imagini; niciun tag `latest`.
- Căile potențiale sunt o analiză defensivă: fiecare relație are stare OBSERVED, INFERRED sau UNKNOWN; nicio cale nu e prezentată ca acces efectiv.
- Serverul MCP e doar-citire, trece prin stratul de servicii, redactează ieșirile și e auditat.
- Evaluarea: fixture-uri etichetate cu set de evaluare înghețat, plus medii vulnerabile publice etichetate înainte de rulare.

## 4. Arhitectura

```
 CLI / UI Next.js ──► API REST (Go) ──► PostgreSQL: joburi, snapshot-uri, findings, audit
                                             ▲
                                             │  lease + fencing token
                                        Worker (Go)
             ┌───────────────┬──────────────┼────────────────┐
             ▼               ▼              ▼                ▼
      Import Terraform   Colector AWS   OPA / Rego      Drift și remediere
      (plan JSON)        (doar citire)  (încorporat)    (diff validat → PR draft)
             └───────────────┴──────┬───────┘
                                    ▼
                     Findings canonice (PostgreSQL)
                                    │  graph outbox
                                    ▼
                     Proiecție Neo4j ──► căi potențiale + puncte de blocare
                                    │
                                    ▼
          Server MCP doar-citire ──► clienți MCP (agenți AI)
```

- API-ul primește cereri și servește rezultate; worker-ul revendică joburi, colectează, normalizează, evaluează și publică snapshot-ul.
- Graful se construiește doar din snapshot-uri finalizate. Dacă Neo4j cade, findings rămân disponibile, iar UI-ul afișează GRAPH_PENDING.
- Căile potențiale se calculează doar pe o proiecție marcată READY.

### Contracte între module

```
Collector.Collect(ctx, scope, sink) (Coverage, error)        // loturi limitate în sink
Normalizer.Normalize(raw) (Resource, FieldStates, error)     // strict pe tip
PolicyEngine.Evaluate(ctx, resource, context) (Result, error)
GraphProjector.Build(ctx, snapshotID) error                  // idempotent
PathAnalyzer.Find(ctx, snapshotID, query) ([]Path, Truncated, error)
PathAnalyzer.ChokePoints(ctx, snapshotID) ([]ChokePoint, error)
DriftEngine.Compare(ctx, baseline, observed, mapping) ([]Diff, error)
Remediator.Propose(ctx, finding, repoRef) (Proposal, error)  // fără efecte în cloud
```

Toate depind de interfețe Go, nu de apeluri HTTP interne. Erori cu wrapping, `context` în fiecare I/O, fără stare globală mutabilă, interogări SQL și Cypher doar parametrizate.

### Structura repository-ului

```
cloud-security-scanner/
├── cmd/  api/  worker/  cspm/  mcp/
├── internal/
│   ├── domain/ scan/ store/ normalize/ redact/ auth/ telemetry/
│   ├── collect/aws/  collect/terraform/
│   ├── policy/  graph/  paths/  drift/  remediate/  github/  mcpserver/
├── policies/            aws/  catalog/  tests/
├── web/                 Next.js
├── api/openapi.yaml
├── migrations/
├── lab/                 fixtures/  expected/  generate/  external/
│                        terraform/safe-live/  terraform/offline-only/
├── benchmarks/          mapping.csv, rapoarte
├── tests/  integration/  e2e/
├── infra/compose/
├── docs/  adr/  runbooks/  aws-coverage.md
└── SPEC.md  CONTRIBUTING.md  PROGRESS.md  TEST_MATRIX.md  LIMITATIONS.md  SECURITY.md  Makefile
```

## 5. Modelul datelor

**Identitate:** provider + scope_id + native_id (regiunea intră în identitate unde e necesar; IAM e global pe cont). Terraform: repository + workspace + adresa completă. Nu deduplici după nume sau tag. Snapshot-urile sunt imutabile.

| **Tabel** | **Câmpuri esențiale** |
|---|---|
| **sources / scans** | UUID; provider; allowed_scope; status; phase; scope_hash; policy_version; idempotency_key unic; cancel_requested |
| **coverage** | scan_id; collector; region; status; pagini; număr; cod de eroare sigur; unic pe scan/collector/region |
| **resources** | snapshot_id; resource_key; type; region; safe_attributes (JSONB); field_states; observed_at; hash |
| **relations** | snapshot_id; from_key; to_key; kind; state (OBSERVED / INFERRED / UNKNOWN); evidence_ref |
| **policy_catalog / evaluations** | policy_id; version; severity; applicable_types; checksum / status; evidence; reason_code |
| **findings** | fingerprint; resource_key; policy_id; severity; priority; confidence; lifecycle; evidence_ref |
| **potential_paths / choke_points** | path_id; node_keys[]; relation_kinds[]; confidence; priority (interval); truncated / node_key; paths_cut |
| **mappings / drift** | tf_address; live_key; verified_by; baseline_id; observed_id; field_path; state |
| **proposals / audit_events** | base_sha; patch_hash; validation_status; approval; pr_ref / actor; action; timestamp |
| **jobs / graph_outbox** | attempt; lease_until; heartbeat; fencing_token; next_run; state |

**Stări de câmp:** fiecare atribut relevant e KNOWN, UNKNOWN, REDACTED, NOT_APPLICABLE sau ERROR. Absent nu înseamnă `false`. Nu păstrezi răspunsul brut al cloud-ului sau planul brut, doar atributele dintr-o listă permisă, cu proveniența (colector, operație SDK, timestamp, schema_version).

## 6. Joburi și API

**Ciclul scanării:** QUEUED → COLLECTING → NORMALIZING → EVALUATING → PUBLISHING → COMPLETED sau PARTIAL; FAILED, CANCELLED. Starea grafului e separată: PENDING, READY, ERROR.

- Worker-ul revendică jobul cu `SELECT ... FOR UPDATE SKIP LOCKED`, setează lease și heartbeat; după expirare, jobul se reia cu attempt nou, iar fencing token-ul blochează worker-ul vechi.
- Fiecare attempt scrie în staging; publicarea snapshot-ului e atomică și nu se mai rescrie.
- Limite inițiale: un job live pe sursă, două joburi pe worker, deadline 10 minute; retry doar pe erori tranzitorii, cu jitter.
- **O scanare PARTIAL nu închide findings** din zone neobservate.

| **Endpoint (/api/v1)** | **Contract** |
|---|---|
| `POST /sources` | Configurație și scope; niciun secret în body |
| `POST /imports/terraform` | Plan JSON limitat, validat și sanitizat în streaming → import_id |
| `POST /scans` | source_id, scope, import_id opțional; header Idempotency-Key → 202 + scan_id |
| `GET /scans/{id}` | Stare, fază, coverage, număr de rezultate, erori redactate |
| `POST /scans/{id}/cancel` | 202, idempotent |
| `GET /scans/{id}/resources` | Filtre tip și regiune, cursor, limit 1–100 |
| `GET /scans/{id}/findings` | Filtre severitate și status, cursor stabil |
| `GET /scans/{id}/graph` | Subgraf limitat (max_nodes), flag de trunchiere |
| `GET /scans/{id}/paths` | Căi potențiale ordonate după prioritate; filtre pe încredere și destinație |
| `GET /scans/{id}/choke-points` | Puncte de blocare, ordonate după căile tăiate |
| `POST /drift/comparisons` | baseline_id, observed_id → 202 + job_id |
| `POST /findings/{id}/proposals` | Repository autorizat, commit SHA, template → 202; fără publicare |
| `POST /proposals/{id}/publish` | Confirmare explicită, legată de patch hash și base SHA |
| `GET /scans/{id}/export` | JSON / CSV sanitizat |

**Reguli:** OpenAPI 3.x, UUID, UTC RFC3339, cursor opac. Coduri 400, 401/403, 404, 409, 413, 422, 429, 503; plic de eroare cu code, mesaj sigur, request_id, retryable. Limite pe body, noduri și timp; teste de contract față de OpenAPI. API-ul nu acceptă host-uri arbitrare pentru colectori.

## 7. Surse de date

### Import Terraform

```
terraform init -backend=false
terraform validate
terraform plan -input=false -out=lab.tfplan      # doar în sandbox-ul propriu
terraform show -json lab.tfplan > lab.plan.json  # nu comiți plan/state; nu rulezi apply
```

- Verifici `format_version`; respingi versiunile majore necunoscute; accepți câmpuri suplimentare compatibile.
- Decoder cu limită de 25 MiB, adâncime și număr de resurse limitate; corpul nu ajunge în loguri.
- Parcurgi `planned_values.root_module` și `child_modules`; păstrezi adresa completă, mode, provider_name, type; corelezi `resource_changes` după adresă.
- Păstrezi acțiunile (create, update, delete, no-op, replace), `after_unknown` și `after_sensitive`; unknown e separat de null; câmpurile sensibile se elimină înainte de persistență.
- Delete-only nu generează findings; replace e semnalat pentru drift. Tipurile nesuportate apar în coverage, nu ca sigure. Nu execuți plugin-uri sau cod din fișier.

### Colector AWS (doar citire)

- `config.LoadDefaultConfig` cu profil SSO/CLI sau rol temporar; verifici `sts:GetCallerIdentity`, contul și regiunea înainte de colectare. Fără chei în UI, fără tokenuri persistate, fără AdministratorAccess.
- Paginatoare SDK, pool regional limitat (4), semafor pe serviciu, deadline pe apel, retry SDK limitat. **AccessDenied = PARTIAL**, nu absență. Detectezi token-uri de paginare repetate.
- Lista exactă de operații și politica IAM minimă stau în `docs/aws-coverage.md`.

| **Serviciu** | **Ce colectezi (și ce nu)** |
|---|---|
| **EC2 / VPC (M)** | Instanțe, subrețele, VPC, security groups, route tables, IGW, NACL, ENI, volume EBS; fără conectare la instanțe |
| **S3 (M)** | Bucket-uri, Block Public Access pe cont și bucket, policy status, versioning, criptare, ownership; fără ListObjects sau GetObject |
| **IAM (M)** | Roluri, politici atașate și inline, versiunea implicită, trust, boundaries; fără credențiale, fără modificări |
| **RDS (V)** | Flag public, criptare, retenția backup-urilor, deletion protection, referințe de rețea |
| **CloudTrail (V)** | Configurația trail-urilor și statusul logging; fără conținutul logurilor |

## 8. Motorul de politici

```
input  = {schema_version, resource, context, field_states}
result = {policy_id, policy_version, status, reason_code,
          severity, evidence_refs, remediation_template_id}
status = PASS | FAIL | UNKNOWN | NOT_APPLICABLE | ERROR
```

- Compilezi fiecare pachet o dată (`PreparedEvalQuery`), din bundle local fixat cu hash; dezactivezi built-in-urile cu I/O extern; deadline și limită de input.
- O regulă primește doar tipurile aplicabile și verifică întâi că atributele sunt KNOWN. Zero rezultate sau rezultate incompatibile = ERROR.
- Fiecare regulă are 4 fixture-uri: pozitiv, negativ, unknown, not-applicable. `opa test policies/` și un test Go de contract rulează în CI.
- Catalog: **20 de reguli în MVP, 10 în V** (Anexa A1). ID-urile se fixează la M0, după verificarea câmpurilor reale. Maparea CIS e opțională, fără text CIS copiat.
- Nu raportezi lipsa criptării S3 când există criptarea implicită AWS; separi baseline-ul organizației de starea efectivă.

## 9. Graful și căile potențiale

Neo4j e o proiecție din snapshot, nu sursă de permisiuni. Noduri: Resource, Identity, NetworkControl, Policy, Finding, DataClassification și un nod virtual **ExternalExposure** pe snapshot. Fiecare nod are snapshot_id, key, kind și nume sanitizat; fiecare relație are evidence_ref, observed_at și **state**.

| **Relație pentru căi** | **Din ce se deduce** | **Stare** |
|---|---|---|
| `EXPOSED_TO` | ExternalExposure → resursă: IP public, ingress 0.0.0.0/0, policy status public | OBSERVED |
| `RUNS_AS` | Resursă de calcul → identitate (instance profile) | OBSERVED |
| `MAY_ASSUME` | Identitate → identitate, din textul trust policy | INFERRED |
| `POLICY_GRANTS` | Identitate → resursă, din Allow pe acțiuni de date | INFERRED, mereu |

- **Cale potențială:** drum de la ExternalExposure la o resursă clasificată sensibilă, doar prin relațiile de mai sus.
- **Încredere:** cea mai slabă relație de pe cale: toate OBSERVED → HIGH; cel puțin una INFERRED → MEDIUM; cel puțin una UNKNOWN → LOW. O cale prin IAM nu depășește MEDIUM.
- **Limite:** cel mult 5 relații pe cale, 200 de noduri vizitate, deadline 3 s (configurabile). La depășire, rezultatul e marcat trunchiat.
- **Puncte de blocare:** nodurile interioare prin care trec cele mai multe căi, cu numărul de căi tăiate.
- **Interzis:** pași de exploatare, comenzi, credențiale, instrucțiuni de escaladare; o permisiune textuală nu devine verdict de acces efectiv.
- **Consistență:** constrângere unică (snapshot_id, key), MERGE parametrizat în loturi, proiecție versionată marcată READY doar după verificarea numărului de noduri și relații; rebuild idempotent.

Evaluarea IAM reală depinde de boundaries, SCP/RCP, session policies, condiții și deny explicit. Nu construiești un evaluator IAM universal; raportezi indicatori de configurare și date lipsă.

## 10. Scor, dovezi și ciclul de viață

```
P_finding = min(100, 15*S + 10*E + 8*C + 4*G)
  S = severitate (Low 1, Medium 2, High 3, Critical 4)
  E = expunere 0–2;  C = criticitate declarată 0–2;  G = coroborare independentă 0–1
P_cale = clamp(0, 100, max(P_finding pe cale) + 10 dacă destinația e sensibilă
                       - 5 pentru fiecare relație INFERRED)
```

- Date lipsă pentru E sau C → interval min/max, nu zero. UI-ul afișează factorii, formula și versiunea. Duplicatele nu cresc G. Scorurile nu se adună între resurse.
- **Încredere:** HIGH (date observate), MEDIUM (inferențe explicite), LOW (incomplet). UNKNOWN nu devine finding; apare ca gol de acoperire.
- **Fingerprint** = hash(workspace, scope, resource_key, policy_id, versiune majoră). Dovada: field_path, valoare sigură, condiția așteptată, timestamp, sursă, încredere.
- **Ciclu:** NEW, PERSISTING, RESOLVED, NOT_REASSESSED. RESOLVED doar cu PASS într-un snapshot nou complet sau cu dispariția confirmată de un inventar complet.
- **Coverage:** numărul de PASS, FAIL, UNKNOWN, N/A, ERROR; conformitate = PASS / (PASS + FAIL), cu numitorul și UNKNOWN afișate separat; excepțiile au motiv și expirare.

## 11. Drift

- Drift-ul se calculează doar față de un **baseline confirmat ca aplicat** (commit, workspace, dată, mapping). Fără confirmare, rezultatul e INTENT_VS_LIVE.
- Maparea tf_address → resource_key e explicită (identificatori confirmați sau selecția operatorului); altfel UNMAPPED sau AMBIGUOUS. Același cont, aceeași regiune, tipuri compatibile.
- Registru pe tip: canonical_path, căi sursă, comparator, relevanță pentru securitate, semantica valorilor implicite. Începi cu 4–6 câmpuri S3, EC2 și RDS.
- **Stări:** MATCH, DIFFERENT, UNKNOWN, UNMAPPED / AMBIGUOUS, MISSING_CONFIRMED, UNMANAGED_CANDIDATE.
- **Acceptare:** cel puțin 12 perechi etichetate (ordine diferită, default explicit vs implicit, redenumire, replacement, import parțial, cross-region, baseline neaplicat); nicio concluzie de drift fără mapping sau coverage suficiente.

## 12. Remediere

Două template-uri în V: Block Public Access pentru un bucket declarat privat și versioning unde politica o cere. Dacă resursa trebuie să fie publică sau valoarea nu e constantă, oferi doar recomandare manuală.

- Verifici finding-ul FAIL, template-ul, repository-ul și commit-ul de bază autorizate, plus mapping-ul.
- Citești HCL dintr-un worktree izolat și rescrii cu `hclwrite`, nu cu regex. Nu atingi module externe, backend, provider, workflow-uri, secrete sau fișiere din afara listei permise.
- Produci un diff minim, determinist, cu hash; verifici idempotența și lipsa secretelor; arăți impactul.
- Rulezi `terraform fmt -check` și `terraform validate` într-un runner restricționat, cu provideri fixați.
- În lab generezi un plan nou, îl reevaluezi: ținta trebuie PASS, fără regresii. Altfel VALIDATION_INCOMPLETE.
- Publicarea cere click explicit și reverifică base SHA, patch hash și expirarea aprobării. Fără merge sau apply.

**Stări:** DRAFT → VALIDATING → VALIDATED / REJECTED / INCOMPLETE → APPROVED → PUBLISHED; un commit de bază schimbat invalidează aprobarea.

## 13. Integrări

### GitHub App

Instalată doar pe repository-ul dedicat; permisiuni: Metadata read, Contents read/write, Pull requests write. Token de instalare temporar; cheia privată doar în secret store. Branch `cspm/fix-<id>`, PR draft, fără force push, fără branch-uri protejate; la retry găsești PR-ul existent după proposal ID.

### Server MCP (doar citire)

| **Unealtă** | **Întoarce** |
|---|---|
| `list_findings(resource_key)` | Findings active, cu severitate, încredere și dovezi redactate |
| `get_potential_paths(resource_key)` | Căile care trec prin resursă, cu starea fiecărei relații |
| `get_resource_exposure(resource_key)` | Dacă resursa e expusă și pe ce dovezi |
| `get_config_changes(resource_key)` | Schimbările dintre ultimele două scanări complete |
| `get_coverage(scope)` | Ce s-a putut citi și ce nu |

MCP Go SDK, transport stdio; trece prin stratul de servicii; lucrează pe ultimul snapshot complet și semnalează PARTIAL în fiecare răspuns. Token dedicat, scope pe workspace, ieșiri redactate și limitate ca dimensiune, rate limit, audit pe fiecare apel. **Nicio unealtă de scriere.**

## 14. Securitate

| **Risc** | **Control** |
|---|---|
| **Credențiale** | Roluri temporare, secrete doar la runtime, redactare pe listă permisă |
| **Acces între workspace-uri** | Toate interogările au scope; teste negative |
| **Import ostil** | Limite de dimensiune și adâncime, validare strictă, deadline, fără execuție |
| **SSRF** | Doar endpoint-urile oficiale SDK; fără host-uri arbitrare |
| **Injecție SQL / Cypher** | Parametri; tipuri din listă permisă |
| **Runner de remediere** | Doar repository-ul de lab, container non-root, fără Docker socket sau secrete, egress minim, limite de resurse |
| **PR neautorizat** | Confirmare explicită, legare de SHA, listă de repository-uri permise |
| **Abuz prin MCP** | Doar citire, token dedicat, scope, redactare, limite, audit |
| **Lanț de livrare** | gitleaks, govulncheck, Trivy, SBOM, imagini semnate, versiuni fixate |
| **Expunere de date** | Redactare, retenție 30 de zile, export sanitizat, UI implicit pe localhost |

**Operare locală:** ascultă doar pe loopback; token de sesiune generat la pornire; cookie SameSite/HttpOnly; CSRF pe operațiile de scriere; CORS strict; rate limit. În V: roluri viewer și operator, autentificare obligatorie pentru acces remote. PostgreSQL și Neo4j nu se expun public. Audit pentru scanare, import, aprobare, publicare, ștergere și apeluri MCP.

## 15. Interfața

| **Ecran** | **Conținut** |
|---|---|
| **Onboarding** | DEMO / OFFLINE / LIVE; scope explicit; test de acces; fără chei în browser |
| **Overview** | Resurse, findings pe severitate, coverage, ultima scanare; live separat de fixture-uri |
| **Scans** | Istoric, progres, anulare, retry, detalii pe colector și regiune |
| **Inventory** | Căutare, filtre, atribute, proveniență, relații |
| **Findings** | Regula, dovezile, recomandarea; severitate, prioritate și încredere separate |
| **Graph** | Subgraf limitat, legendă pentru starea relațiilor, dovezi în tooltip |
| **Căi potențiale** | Căi ordonate după prioritate, fiecare pas cu dovada și starea lui; puncte de blocare; mesaj vizibil „cale potențială, nu acces demonstrat” |
| **Drift** | Baseline și live compatibile, diferențe pe câmp, UNKNOWN vizibil |
| **Remediation** | Diff, validare, impact, aprobare, link la PR |
| **Reports / settings** | Export sanitizat, retenție, versiunile catalogului, starea integrărilor |

Next.js nu dublează logica backend-ului; proxy same-origin; stări empty, loading, error, partial; accesibilitate (aria-label, contrast, tastatură).

## 16. Laborator și date de test

| **Nivel** | **Conținut** |
|---|---|
| **L0** | Fixture-uri sintetice (sigure și nesigure) cu `expected.json` și seed fix; fără cont cloud |
| **L1** | Planuri Terraform de test, niciodată aplicate dacă sunt riscante |
| **L2** | Cont AWS sandbox propriu: **doar resurse sigure**, date fictive, acces doar-citire, scope redus |
| **L3** | TerraGoat doar ca plan (niciodată aplicat); Kubernetes Goat doar în kind local, deconectat de cloud (E1) |

```
lab/fixtures/aws/            JSON sanitizat pe tip
lab/fixtures/terraform/      planuri sintetice etichetate
lab/fixtures/paths/          grafuri cu căi potențiale etichetate
lab/expected/                oracol independent de scanner
lab/terraform/safe-live/     resurse minimale aprobate
lab/terraform/offline-only/  nu se aplică niciodată
lab/external/                etichete TerraGoat și Kubernetes Goat
lab/generate/                generator determinist, cu seed
```

- **Ground truth:** cel puțin 100 de cazuri etichetate (case_id, sursă, tip, policy_id/versiune, status așteptat, motiv, căi de dovadă), cu PASS, FAIL, UNKNOWN, N/A, erori și cazuri limită.
- **Căi:** cel puțin 15 grafuri etichetate (căi așteptate, încredere, puncte de blocare, cazuri fără cale, cicluri, noduri lipsă, trunchiere).
- Etichetele se scriu **înainte** de rulare. Setul de evaluare e înghețat și separat de setul de dezvoltare; regulile se ajustează doar cu jurnal și versiune nouă.
- TerraGoat: scrii etichetele din cod înainte de prima rulare; generezi planul offline (provider fără validarea credențialelor) sau cu rolul doar-citire.
- **Cost și siguranță:** cont sandbox separat cu MFA, alertă de buget, inventar înainte și după, cleanup manual. Nu presupui Free Tier, nu creezi EC2, RDS sau Kubernetes gestionat pentru demo, **nu configurezi acces public sau permisiuni riscante în cloud**.
- Fără cont AWS: continui offline și marchezi LIVE_NOT_VALIDATED; nicio afirmație despre AWS live fără test real documentat.

## 17. Testare și benchmark

| **Nivel** | **Ce testezi** |
|---|---|
| **Unit** | Normalizare, stări de câmp, parsare, fingerprint, scor, mapping, generator de patch; `go test ./... -race` |
| **Reguli** | Cele 4 fixture-uri pe regulă, contract Go; `opa test` cu coverage |
| **Integrare** | PostgreSQL și Neo4j reale (Testcontainers), migrații, lease și retry, snapshot atomic, rebuild |
| **Securitate** | Secret canary, acces între workspace-uri, input enorm, path traversal, injecție, repository neautorizat, aprobare expirată |
| **Căi** | Golden tests pe grafurile etichetate, determinism, trunchiere, deadline, încredere corectă |
| **MCP** | Contract pe fiecare unealtă, redactare, apel neautentificat respins |
| **E2E** | Flux offline complet, scanare parțială, diff, export, PR draft în repository de test (Playwright) |
| **Live smoke** | Apeluri SDK doar-citire pe sandbox, inventar verificat, permisiuni lipsă |

**Metrici:** TP = FAIL așteptat și detectat; FP = PASS așteptat, FAIL detectat; FN = FAIL așteptat nedetectat (UNKNOWN și ERROR pe un FAIL așteptat contează ca FN). Precision = TP/(TP+FP), Recall = TP/(TP+FN), F1 = 2PR/(P+R); numitor zero → N/A. Raportezi coverage, matricea de confuzie și rezultatele pe regulă. Pentru căi: recall pe căile etichetate, căi neetichetate raportate, acordul încrederii, punctele de blocare corecte.

**Baseline-uri:** Prowler (live), Checkov (plan), Kubescape (Kubernetes, în E1), cu versiuni fixate, doar pe controale echivalente și pe aceeași intrare; maparea în `benchmarks/mapping.csv`; N/C dacă nu rulează pe aceeași intrare. Nu compari numărul total de reguli.

**Performanță:** generator sintetic de 1k, 5k și 20k resurse; un warm-up și minim 5 rulări; mediană, p95 (sau maxim), memorie maximă, CPU, hardware, seed; măsori separat ingest, reguli, proiecție, subgraf și căi. Țintă: 5k resurse fără OOM pe laptop; subgraf în 3 s sau timeout explicit.

## 18. Etapele de implementare

| **Etapă** | **Ore** | **Rezultat** |
|---|---|---|
| **M0** Bootstrap | 8–14 | Repository pornit, versiuni fixate, Compose, primele teste |
| **M1** Terraform + politici | 20–32 | Import offline, 12–15 reguli, raport persistent |
| **M2** AWS + MVP | 25–40 | Colectori AWS, 20 de reguli, dashboard, export |
| **M3** Graf, căi, risc, drift | 34–52 | Neo4j, căi potențiale, puncte de blocare, scor, drift, 30 de reguli |
| **M4** Remediere + GitHub | 22–36 | Template-uri validate, PR draft |
| **M5** Hardening, MCP, release | 31–49 | Server MCP, benchmark, securitate CI, v1.0 |

### Înainte de M0

- Cont AWS separat pentru sandbox, cu MFA pe root și alertă de buget (opțional; fără el lucrezi offline).
- Instalate: Go, Node.js, Docker Desktop, Terraform, OPA CLI, AWS CLI, kind, kubectl; Prowler și Checkov pentru comparații.
- Repository GitHub nou, privat până la release; conținutul acestui document salvat ca `SPEC.md` (Markdown) în rădăcina lui.

### M0 — Bootstrap (8–14 h)

- Pe lângă `SPEC.md`, creezi `CONTRIBUTING.md` (convențiile repository-ului), `PROGRESS.md`, `TEST_MATRIX.md` și cele 9 ADR-uri; fixezi versiunile Go, Node, PostgreSQL, Neo4j, OPA, Terraform.
- gitleaks în pre-commit și în CI din primul commit.
- Docker Compose cu health checks (profile `core` și `graph`), migrator, seed demo; API cu `/healthz` și `/readyz`; CLI schelet.
- Teste minime: o interogare PostgreSQL, una Neo4j, o evaluare OPA pregătită, importul unui plan fixture, un apel `sts:GetCallerIdentity` dacă ai cont.
- Makefile: `doctor bootstrap up down migrate lint test test-integration test-e2e scan-demo bench`.
- **Poartă:** `make doctor`, `make test`, `make up` și smoke test trec pe un checkout curat; niciun secret în Git.

### M1 — Terraform offline și motorul de politici (20–32 h)

- Modelul canonic, importul pe listă permisă, normalizarea, worker-ul cu lease, persistența snapshot-urilor.
- Primele 12–15 reguli cu câte 4 fixture-uri; CLI `cspm scan --fixture ...` cu ieșire JSON sanitizată.
- Fixture-uri: unknown, sensitive, invalid, module imbricate, cazuri golden; UI minim: scan, findings, coverage.
- **Poartă:** raport persistent; cazurile așteptate verificate automat; secret canary absent; rerun determinist; cancel și timeout nu lasă snapshot fals finalizat.

### M2 — AWS și MVP (25–40 h)

- Colectori EC2/VPC/EBS, S3, IAM; verificarea identității, paginare, concurență limitată, coverage pe serviciu și regiune.
- Catalogul la 20 de reguli; dashboard complet, istoric, export, OpenAPI; teste pe bază de date reală; retry și fencing.
- **Poartă:** E2E offline; teste pe fixture-uri SDK; scanarea parțială nu închide findings; 20 de reguli testate; live smoke documentat sau blocaj explicit. MVP-ul nu depinde de Neo4j sau GitHub.

### M3 — Graf, căi potențiale, scor și drift (34–52 h)

- Proiecția Neo4j cu constrângeri, outbox și rebuild idempotent; vizualizare Cytoscape.
- Relațiile EXPOSED_TO, RUNS_AS, MAY_ASSUME, POLICY_GRANTS cu stare și dovezi; `PathAnalyzer` cu limite și deadline; puncte de blocare; ecranul „Căi potențiale”; cele 15+ grafuri etichetate.
- Scorul de prioritate, fingerprints și ciclul de viață; mapping și drift; colectorii RDS și CloudTrail; catalogul la 30 de reguli.
- **Poartă:** graf sintetic de 5k cu raport de timp și memorie; toate căile etichetate găsite cu încrederea corectă, nicio cale în cazurile „fără cale”; 12 perechi de drift etichetate; nicio concluzie de acces efectiv din relații incomplete.

### M4 — Remediere și GitHub (22–36 h)

- Cele două template-uri, patch prin AST, validare în runner restricționat, plan nou și reevaluare, UI pentru diff și aprobare.
- GitHub App pe repository-ul propriu, token temporar, PR draft doar după aprobare.
- **Poartă:** două scenarii end-to-end; regresii verificate; teste pentru commit schimbat, repository refuzat, publicare dublă. Fără GitHub disponibil: diff exportat și integrarea marcată neverificată.

### M5 — Hardening, MCP, benchmark și release (31–49 h)

- Serverul MCP cu cele 5 unelte și testele lor.
- Evaluarea pe setul înghețat și pe TerraGoat; comparația cu Prowler și Checkov; testele de performanță.
- Trivy, SBOM și semnarea imaginilor; observabilitate, Playwright, teste de securitate, backup și restore, retenție.
- Documentația de release și video demo.
- **Poartă:** tag v1.0 reprodus pe checkout curat; toate cerințele V cu PASS sau blocaj explicit; fără credențiale în repository; export sanitizat.

### E1 — Kubernetes (29–51 h) și E2 — Azure (20–35 h)

- **E1:** client-go și import YAML; cluster kind propriu, namespace-uri din listă permisă, ServiceAccount doar cu get și list. Nu citești Secret, loguri, volume și nu faci exec. Reguli pe securityContext, limite, expunerea serviciilor, RBAC, NetworkPolicy. Kubernetes Goat local cu etichete și comparație cu Kubescape. **Poartă:** 10 reguli, 30 de cazuri etichetate, colector real pe cluster, o investigație documentată prin serverul MCP al scanner-ului.
- **E2:** azidentity, Resource Graph sau ARM; scope pe subscription sau resource group proprii, rol Reader; Storage Accounts, NSG, metadate VM; 8–10 reguli; fără VM-uri create pentru benchmark.

### Definition of done (fiecare etapă)

Codul rulează; testele au ieșire verificabilă; `TEST_MATRIX.md` și `PROGRESS.md` (comenzi, commit, limite) sunt actualizate; README-ul e la zi; niciun mock prezentat ca integrare reală. O schimbare de stack cere întâi un ADR.

## 19. CI/CD, observabilitate, livrabile

- **CI pe fiecare PR:** gofmt, go vet, golangci-lint, `go test -race`, `opa test`, typecheck și lint web, build, integrare (PostgreSQL, Neo4j), E2E, govulncheck, npm audit, gitleaks, Trivy cu prag pe vulnerabilități critice. Fără credențiale cloud, fără Terraform apply.
- **Live:** workflow manual separat, cu aprobare de environment și credențiale temporare; niciodată pe PR-uri din surse nesigure.
- **Release:** imagini cu tag și checksum, SBOM (Syft), semnătură (cosign).
- **Metrici:** `scan_duration_seconds`, `scans_total{status,source_type}`, `collector_errors_total{service,code}`, `queue_depth`, `policy_eval_duration_seconds`, `graph_projection_duration_seconds`, `path_analysis_duration_seconds`, `paths_truncated_total`, `partial_scans_total`, `mcp_requests_total{tool,status}`; fără ARN-uri în etichete.
- **Runbook-uri:** job blocat, lease expirat, acces refuzat, graf în așteptare, token expirat, cleanup.
- **Livrabile:** README cu rezultatele întâi și quickstart offline de 5–10 minute; ADR-uri; catalogul de reguli; OpenAPI; threat model; ghidul lab-ului; benchmark cu seed, hardware și versiuni; capturi reale; video demo de 3–5 minute; `LIMITATIONS.md`, `SECURITY.md`, licență.

## Anexa A1. Catalogul de reguli

FAIL = abatere demonstrată pe câmpuri cunoscute; PASS = condiție verificată; UNKNOWN = câmpuri necesare indisponibile; N/A = neaplicabil. Baseline propus, nu certificare CIS.

| **ID** | **Nivel** | **Condiție** |
|---|---|---|
| **S3-01 High** | M | Bucket declarat privat: toate cele 4 flaguri Block Public Access active pe bucket |
| **S3-02 High** | M | Contul are cele 4 protecții active, dacă baseline-ul o cere (fără dublarea scorului cu S3-01) |
| **S3-03 High** | M | Bucket declarat privat: policy status nu e public |
| **S3-04 Medium** | M | Bucket critic: versioning Enabled (Suspended ≠ Enabled) |
| **S3-05 Medium** | M | Tipul de criptare respectă baseline-ul (criptarea implicită AWS nu e „lipsă”) |
| **S3-06 Medium** | M | Ownership controls = BucketOwnerEnforced; neobservabil = UNKNOWN |
| **S3-07 Low** | M | Tag owner prezent, dacă e cerut |
| **EC2-01 Medium** | M | Fără IPv4 public pe o instanță declarată doar-privată |
| **EC2-02 High** | M | IMDSv2 obligatoriu (HttpTokens = required) |
| **EC2-03 Medium** | M | Volum EBS criptat |
| **EC2-04 Medium** | M | Ingress-ul security group nu depășește CIDR-urile aprobate |
| **EC2-05 Medium** | M | Regulile security group au descrieri |
| **EC2-06 Low** | M | Tag owner pe instanță, dacă e cerut |
| **EC2-07 Medium** | M | Referințele de rețea se rezolvă într-un snapshot complet (gol de inventar) |
| **IAM-01 High** | M | Politica conține o permisiune globală explicită (fără calcul de acces efectiv) |
| **IAM-02 Medium** | M | Boundary prezent pe rolurile pentru care baseline-ul îl cere |
| **IAM-03 Medium** | M | Trust conform tipului de identitate permis; condiții neacoperite = UNKNOWN |
| **IAM-04 Low** | M | Tag owner pe rol, dacă e cerut |
| **IAM-05 Medium** | M | Metadatele versiunii implicite ale politicii custom sunt disponibile |
| **IAM-06 Medium** | M | Inventarul politicilor atașate și inline e complet (evaluare de acoperire) |
| **RDS-01 High** | V | Instanță declarată privată: PubliclyAccessible = false |
| **RDS-02 High** | V | StorageEncrypted = true |
| **RDS-03 Medium** | V | BackupRetentionPeriod ≥ minimul local |
| **RDS-04 Medium** | V | DeletionProtection = true, unde e cerut |
| **RDS-05 Low** | V | Tag owner prezent |
| **CT-01 High** | V | Trail desemnat: IsLogging = true |
| **CT-02 Medium** | V | IsMultiRegionTrail conform cerinței |
| **CT-03 Medium** | V | LogFileValidationEnabled conform baseline-ului |
| **DRIFT-01 Medium** | V | Câmp de securitate diferit de baseline-ul aplicat confirmat |
| **COVER-01 Medium** | V | Colector obligatoriu incomplet (alertă operațională, separată) |

IAM-06 și COVER-01 sunt evaluări de acoperire și nu intră în precision/recall.

## Anexa A2. Regula S3-01 și testele ei

Cod de pornire pentru M1, scris pe contractul din secțiunea 8; încă nerulat. Îl verifici cu `opa test`.

```
# METADATA
# title: S3-01 Block Public Access complet pe bucket-ul declarat privat
# custom:
#   policy_id: S3-01
#   version: 1
#   severity: high
#   applicable_types: [aws.s3.bucket]
package cspm.aws.s3.s3_01
import rego.v1
flags := ["block_public_acls", "ignore_public_acls",
          "block_public_policy", "restrict_public_buckets"]
declared_private := object.get(object.get(input, "context", {}), "declared_private", false)
states := object.get(input, "field_states", {})
pab := object.get(object.get(object.get(input, "resource", {}), "attributes", {}),
                  "public_access_block", {})
unknown_flags := [f | some f in flags;
    object.get(states, sprintf("public_access_block.%s", [f]), "UNKNOWN") != "KNOWN"]
missing := [f | some f in flags; object.get(pab, f, false) != true]
default result := {"status": "ERROR", "reason_code": "UNEVALUATED"}
result := {"status": "NOT_APPLICABLE", "reason_code": "NOT_DECLARED_PRIVATE"} if {
    declared_private != true
}
result := {"status": "UNKNOWN", "reason_code": "FIELDS_UNAVAILABLE",
           "fields": unknown_flags} if {
    declared_private == true
    count(unknown_flags) > 0
}
result := {"status": "FAIL", "reason_code": "PUBLIC_ACCESS_NOT_BLOCKED",
           "evidence": {"missing_flags": missing}} if {
    declared_private == true
    count(unknown_flags) == 0
    count(missing) > 0
}
result := {"status": "PASS", "reason_code": "ALL_FLAGS_ENABLED"} if {
    declared_private == true
    count(unknown_flags) == 0
    count(missing) == 0
}
package cspm.aws.s3.s3_01_test
import rego.v1
import data.cspm.aws.s3.s3_01 as p
known := {"public_access_block.block_public_acls": "KNOWN",
          "public_access_block.ignore_public_acls": "KNOWN",
          "public_access_block.block_public_policy": "KNOWN",
          "public_access_block.restrict_public_buckets": "KNOWN"}
test_fail_when_one_flag_is_off if {
    p.result.status == "FAIL" with input as {
        "context": {"declared_private": true}, "field_states": known,
        "resource": {"attributes": {"public_access_block": {
            "block_public_acls": true, "ignore_public_acls": true,
            "block_public_policy": false, "restrict_public_buckets": true}}}
    }
}
test_unknown_when_fields_are_missing if {
    p.result.status == "UNKNOWN" with input as {
        "context": {"declared_private": true}, "field_states": {},
        "resource": {"attributes": {}}
    }
}
test_not_applicable_for_public_bucket if {
    p.result.status == "NOT_APPLICABLE" with input as {"context": {"declared_private": false}}
}
```

## Anexa A3. Interogările pentru căi și un caz etichetat

Cod de pornire pentru M3, parametrizat și limitat; încă nerulat.

```
// Căi potențiale în snapshotul curent, cel mult 5 relații
MATCH p = (src:ExternalExposure {snapshot_id: $snapshot})-[*1..5]->
          (dst:Resource {snapshot_id: $snapshot, classification: 'sensitive'})
WHERE all(r IN relationships(p)
          WHERE type(r) IN $allowed_rel_types AND r.snapshot_id = $snapshot)
WITH p, [r IN relationships(p) | r.state] AS states
RETURN p,
       CASE WHEN 'UNKNOWN' IN states THEN 'LOW'
            WHEN 'INFERRED' IN states THEN 'MEDIUM'
            ELSE 'HIGH' END AS confidence,
       length(p) AS hops
ORDER BY hops
LIMIT $max_paths;
// Puncte de blocare
MATCH p = (src:ExternalExposure {snapshot_id: $snapshot})-[*1..5]->
          (dst:Resource {snapshot_id: $snapshot, classification: 'sensitive'})
WHERE all(r IN relationships(p) WHERE type(r) IN $allowed_rel_types)
UNWIND nodes(p)[1..-1] AS n
RETURN n.key AS node, count(DISTINCT p) AS paths_cut
ORDER BY paths_cut DESC
LIMIT 10;
case_id: path-001
snapshot_fixture: lab/fixtures/paths/web-to-customer-data.json
expected_paths:
  - nodes: [external, ec2:i-web01, iam-role:web-role, s3:customer-data]
    relations: [EXPOSED_TO, RUNS_AS, POLICY_GRANTS]
    expected_confidence: MEDIUM      # POLICY_GRANTS e mereu INFERRED
expected_choke_points: [iam-role:web-role]
must_not_find:
  - any_path_to: s3:public-assets    # nu e clasificat sensibil
```

## Anexa A4. Documentație de referință

- AWS SDK for Go v2: https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html
- AWS SDK for Go v2: retries și timeouts: https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-retries-timeouts.html
- Terraform: formatul JSON: https://developer.hashicorp.com/terraform/internals/json-format
- Terraform: date sensibile: https://developer.hashicorp.com/terraform/language/manage-sensitive-data
- OPA: integrare Go: https://www.openpolicyagent.org/docs/integration
- OPA: testarea politicilor: https://www.openpolicyagent.org/docs/policy-testing
- AWS S3: Block Public Access: https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html
- AWS IAM: logica de evaluare: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html
- Neo4j: tranzacții în driverul Go: https://neo4j.com/docs/go-manual/current/transactions/
- GitHub App: permisiuni: https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app
- Model Context Protocol: https://modelcontextprotocol.io
- MCP Go SDK: https://github.com/modelcontextprotocol/go-sdk
- Kubernetes: bune practici RBAC: https://kubernetes.io/docs/concepts/security/rbac-good-practices/
- Azure Resource Graph: https://learn.microsoft.com/en-us/azure/governance/resource-graph/overview
- Prowler: https://docs.prowler.com/
- Checkov: https://www.checkov.io/
- TerraGoat: https://github.com/bridgecrewio/terragoat
- Kubernetes Goat: https://github.com/madhuakula/kubernetes-goat
- Kubescape: https://github.com/kubescape/kubescape
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks
