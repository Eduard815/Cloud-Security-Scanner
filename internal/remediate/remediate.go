// Package remediate proposes code-only fixes. It reads HCL from an isolated
// worktree, rewrites it with hclwrite (never regex), produces a minimal,
// deterministic, hashed diff, validates it, and never touches the cloud.
// Publishing happens elsewhere, only after explicit approval bound to the
// patch hash and base commit.
package remediate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/pmezard/go-difflib/difflib"
	"github.com/zclconf/go-cty/cty"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// State of a proposal (SPEC §12).
type State string

const (
	StateDraft      State = "DRAFT"
	StateValidating State = "VALIDATING"
	StateValidated  State = "VALIDATED"
	StateRejected   State = "REJECTED"
	StateIncomplete State = "INCOMPLETE"
	StateApproved   State = "APPROVED"
	StatePublished  State = "PUBLISHED"
	// StateFailed: the proposal job could not produce a patch (e.g. no worktree at the base
	// commit); ErrorCode and ErrorMessage say why. Nothing was written to the repository.
	StateFailed State = "FAILED"
)

// FileChange is one rewritten file.
type FileChange struct {
	Path   string `json:"path"`
	Before string `json:"-"`
	After  string `json:"after"`
}

// Step is one validation step.
type Step struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS | FAIL | SKIPPED
	Detail string `json:"detail,omitempty"`
}

// Proposal is a validated-or-not code change for one finding.
type Proposal struct {
	ID                 string       `json:"id"`
	FindingFingerprint string       `json:"finding_fingerprint"`
	PolicyID           string       `json:"policy_id"`
	ResourceKey        string       `json:"resource_key"`
	TemplateID         string       `json:"template_id"`
	TerraformAddress   string       `json:"terraform_address"`
	Title              string       `json:"title"`
	Repository         string       `json:"repository"`
	BaseSHA            string       `json:"base_sha"`
	Files              []FileChange `json:"files"`
	Diff               string       `json:"diff"`
	PatchHash          string       `json:"patch_hash"`
	Impact             string       `json:"impact"`
	State              State        `json:"state"`
	Steps              []Step       `json:"validation"`
	ManualOnly         bool         `json:"manual_only"`
	Recommendation     string       `json:"recommendation,omitempty"`
	ApprovedBy         string       `json:"approved_by,omitempty"`
	ApprovedPatchHash  string       `json:"approved_patch_hash,omitempty"`
	ApprovedBaseSHA    string       `json:"approved_base_sha,omitempty"`
	ApprovalExpiresAt  *time.Time   `json:"approval_expires_at,omitempty"`
	PRRef              string       `json:"pr_ref,omitempty"`
	ErrorCode          string       `json:"error_code,omitempty"`
	ErrorMessage       string       `json:"error_message,omitempty"`
	CreatedAt          time.Time    `json:"created_at"`
}

// Request for a proposal.
type Request struct {
	Finding        domain.Finding
	TerraformAddr  string // mapped address of the resource in the repository
	DeclaredPublic bool
	TemplateID     string
	Repository     string
	BaseSHA        string
	WorktreeDir    string
	AllowedRepos   []string
	Now            time.Time
}

// Errors returned to API clients.
var (
	ErrNotFail          = redact.NewSafe("FINDING_NOT_FAIL", "only active FAIL findings can be remediated", false, nil)
	ErrTemplateMismatch = redact.NewSafe("TEMPLATE_MISMATCH", "the template does not remediate this policy", false, nil)
	ErrRepoNotAllowed   = redact.NewSafe("REPOSITORY_NOT_ALLOWED", "repository is not in the allow list", false, nil)
	ErrBadBaseSHA       = redact.NewSafe("INVALID_BASE_SHA", "base commit must be a 40-character hex SHA", false, nil)
	ErrNoMapping        = redact.NewSafe("NO_MAPPING", "the finding has no Terraform address mapping", false, nil)
	ErrUnsupportedAddr  = redact.NewSafe("UNSUPPORTED_ADDRESS", "only root-module and local-module resources are patched", false, nil)
	ErrNotApproved      = redact.NewSafe("NOT_APPROVED", "proposal is not approved", false, nil)
	ErrApprovalExpired  = redact.NewSafe("APPROVAL_EXPIRED", "approval expired; approve again", false, nil)
	ErrBaseChanged      = redact.NewSafe("BASE_CHANGED", "base commit changed; the approval is invalidated", false, nil)
	ErrPatchChanged     = redact.NewSafe("PATCH_CHANGED", "patch differs from the approved patch hash", false, nil)
	ErrAlreadyPublished = redact.NewSafe("ALREADY_PUBLISHED", "proposal already published", false, nil)
	ErrCannotApprove    = redact.NewSafe("CANNOT_APPROVE", "only VALIDATED proposals (or INCOMPLETE with explicit acknowledgement) can be approved", false, nil)
)

// Propose builds the patch (no validation beyond structural checks; see Validate).
func Propose(ctx context.Context, req Request) (*Proposal, error) {
	if req.Now.IsZero() {
		req.Now = time.Now()
	}
	tpl, ok := Templates[req.TemplateID]
	if !ok {
		return nil, redact.NewSafe("UNKNOWN_TEMPLATE", "unknown remediation template", false, nil)
	}
	if req.Finding.Lifecycle == domain.LifecycleResolved || req.Finding.PolicyID == "" {
		return nil, ErrNotFail
	}
	if tpl.PolicyID != req.Finding.PolicyID {
		return nil, ErrTemplateMismatch
	}
	if !contains(req.AllowedRepos, req.Repository) {
		return nil, ErrRepoNotAllowed
	}
	if !isSHA(req.BaseSHA) {
		return nil, ErrBadBaseSHA
	}
	if req.TerraformAddr == "" {
		return nil, ErrNoMapping
	}
	p := &Proposal{
		ID:                 domain.HashBytes([]byte(req.Finding.Fingerprint + "|" + req.TemplateID + "|" + req.BaseSHA))[:16],
		FindingFingerprint: req.Finding.Fingerprint, PolicyID: req.Finding.PolicyID, ResourceKey: req.Finding.ResourceKey,
		TemplateID: tpl.ID, TerraformAddress: req.TerraformAddr, Title: tpl.Title, Repository: req.Repository, BaseSHA: req.BaseSHA, Impact: tpl.Impact,
		State: StateDraft, CreatedAt: req.Now.UTC(),
	}
	if req.DeclaredPublic {
		p.ManualOnly = true
		p.State = StateRejected
		p.Recommendation = "The resource is declared public; Block Public Access would break its intended use. Review the declaration manually."
		return p, nil
	}
	dir, bucket, err := locate(req.WorktreeDir, req.TerraformAddr)
	if err != nil {
		return nil, err
	}
	mod, before, err := load(dir, req.WorktreeDir)
	if err != nil {
		return nil, err
	}
	if err := tpl.apply(mod, bucket); err != nil {
		var m errManual
		if errors.As(err, &m) {
			p.ManualOnly = true
			p.State = StateRejected
			p.Recommendation = m.reason + ". Apply the change by hand; no patch was generated."
			return p, nil
		}
		return nil, redact.NewSafe("PATCH_FAILED", err.Error(), false, err)
	}
	for _, path := range mod.order {
		after := string(hclwrite.Format(mod.files[path].Bytes()))
		if after != before[path] {
			p.Files = append(p.Files, FileChange{Path: path, Before: before[path], After: after})
		}
	}
	if len(p.Files) == 0 {
		return nil, redact.NewSafe("NO_CHANGE", "the code already satisfies the template; re-scan the live configuration", false, nil)
	}
	p.Diff = unifiedDiff(p.Files)
	p.PatchHash = domain.HashBytes([]byte(p.Diff))
	return p, nil
}

// locate maps an address to the module directory and bucket name.
// Supports root-module addresses and module.<name>.<type>.<name> for local modules.
func locate(root, addr string) (string, string, error) {
	parts := strings.Split(stripIndex(addr), ".")
	switch {
	case len(parts) == 2 && parts[0] == "aws_s3_bucket":
		return root, parts[1], nil
	case len(parts) == 4 && parts[0] == "module" && parts[2] == "aws_s3_bucket":
		src, err := localModuleSource(root, parts[1])
		if err != nil {
			return "", "", err
		}
		return src, parts[3], nil
	}
	return "", "", ErrUnsupportedAddr
}

func stripIndex(addr string) string {
	var b strings.Builder
	depth := 0
	for _, c := range addr {
		switch {
		case c == '[':
			depth++
		case c == ']':
			depth--
		case depth == 0:
			b.WriteRune(c)
		}
	}
	return b.String()
}

// localModuleSource resolves module "<name>" { source = "./..." } inside root.
func localModuleSource(root, name string) (string, error) {
	files, _ := filepath.Glob(filepath.Join(root, "*.tf"))
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			return "", err
		}
		file, diags := hclwrite.ParseConfig(src, f, hcl.InitialPos)
		if diags.HasErrors() {
			continue
		}
		for _, b := range file.Body().Blocks() {
			if b.Type() != "module" || len(b.Labels()) != 1 || b.Labels()[0] != name {
				continue
			}
			a := b.Body().GetAttribute("source")
			if a == nil {
				return "", ErrUnsupportedAddr
			}
			s := strings.Trim(strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes())), `"`)
			if !strings.HasPrefix(s, "./") && !strings.HasPrefix(s, "../") {
				return "", redact.NewSafe("EXTERNAL_MODULE", "resource lives in an external module; not patched", false, nil)
			}
			dir := filepath.Clean(filepath.Join(root, s))
			if !within(root, dir) {
				return "", redact.NewSafe("PATH_TRAVERSAL", "module source escapes the worktree", false, nil)
			}
			return dir, nil
		}
	}
	return "", ErrUnsupportedAddr
}

// load parses the allow-listed files of a module directory (*.tf only, no
// subdirectories, no symlinks, no files that declare backends or providers are rewritten).
func load(dir, root string) (*module, map[string]string, error) {
	if !within(root, dir) {
		return nil, nil, redact.NewSafe("PATH_TRAVERSAL", "directory escapes the worktree", false, nil)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read module dir: %w", err)
	}
	m := &module{files: map[string]*hclwrite.File{}}
	before := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tf") || strings.HasPrefix(e.Name(), ".") || e.Type()&fs.ModeSymlink != 0 {
			continue
		}
		full := filepath.Join(dir, e.Name())
		src, err := os.ReadFile(full)
		if err != nil {
			return nil, nil, err
		}
		if len(src) > 1<<20 {
			return nil, nil, redact.NewSafe("FILE_TOO_LARGE", "terraform file exceeds 1 MiB", false, nil)
		}
		f, diags := hclwrite.ParseConfig(src, e.Name(), hcl.InitialPos)
		if diags.HasErrors() {
			return nil, nil, redact.NewSafe("HCL_PARSE_ERROR", "a terraform file does not parse", false, nil)
		}
		rel, _ := filepath.Rel(root, full)
		rel = filepath.ToSlash(rel)
		m.files[rel] = f
		m.order = append(m.order, rel)
		before[rel] = string(src)
	}
	sort.Strings(m.order)
	return m, before, nil
}

func within(root, p string) bool {
	r, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	a, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(r, a)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func unifiedDiff(files []FileChange) string {
	var b strings.Builder
	for _, f := range files {
		d, _ := difflib.GetUnifiedDiffString(difflib.UnifiedDiff{
			A: difflib.SplitLines(f.Before), B: difflib.SplitLines(f.After),
			FromFile: "a/" + f.Path, ToFile: "b/" + f.Path, Context: 3,
		})
		b.WriteString(d)
	}
	return b.String()
}

// ValidateOptions configure the restricted runner and re-evaluation.
type ValidateOptions struct {
	TerraformBin string // empty: look up "terraform" on PATH; not found => steps SKIPPED
	Timeout      time.Duration
	// ProviderMirror is a Terraform filesystem mirror. Providers are installed only
	// from it, so the runner never downloads anything. Empty: validate and plans are SKIPPED.
	ProviderMirror string
	// PluginCache keeps unpacked providers between runs (optional, writable).
	PluginCache string
	// Reevaluate runs the scanner on a fresh plan of the patched code and reports
	// whether the target finding passes and no new FAIL appeared. Nil => SKIPPED.
	// An error wrapping ErrPlanUnavailable also means SKIPPED, any other error FAIL.
	Reevaluate func(ctx context.Context) (targetPass bool, regressions []string, err error)
}

// ErrPlanUnavailable: this runner cannot plan the configuration (no terraform, no
// provider mirror, or the original code itself needs cloud access to plan).
var ErrPlanUnavailable = errors.New("terraform plan unavailable in the restricted runner")

// Validate runs every check and sets VALIDATED, REJECTED or INCOMPLETE.
func Validate(ctx context.Context, p *Proposal, worktree string, opts ValidateOptions) {
	if p.ManualOnly || len(p.Files) == 0 {
		return
	}
	p.State = StateValidating
	p.Steps = nil
	add := func(name, status, detail string) {
		p.Steps = append(p.Steps, Step{Name: name, Status: status, Detail: detail})
	}

	// 1. Files allowed and protected blocks untouched.
	ok := true
	for _, f := range p.Files {
		if !strings.HasSuffix(f.Path, ".tf") || strings.Contains(f.Path, "..") || strings.HasPrefix(f.Path, ".") {
			ok = false
		}
		if protectedChanged(f.Before, f.After) {
			ok = false
		}
	}
	add("allowed_files_only", passFail(ok), "only *.tf in the target module; terraform/provider/backend/module blocks unchanged")
	// 2. No secrets in added lines.
	secret := false
	for _, line := range strings.Split(p.Diff, "\n") {
		if strings.HasPrefix(line, "+") && redact.ContainsSecret(line) {
			secret = true
		}
	}
	add("no_secrets", passFail(!secret), "")
	// 3. Syntax and canonical formatting (in-process, the same formatter terraform fmt uses).
	fmtOK, syntaxOK := true, true
	parser := hclparse.NewParser()
	for _, f := range p.Files {
		if string(hclwrite.Format([]byte(f.After))) != f.After {
			fmtOK = false
		}
		if _, diags := parser.ParseHCL([]byte(f.After), f.Path); diags.HasErrors() {
			syntaxOK = false
		}
	}
	add("hcl_syntax", passFail(syntaxOK), "")
	add("hcl_format", passFail(fmtOK), "hclwrite canonical format")
	// 4. Idempotency: re-applying the template changes nothing; diff is deterministic.
	add("idempotent", passFail(idempotent(p, worktree)), "")
	// 5. terraform fmt -check and validate in a restricted runner.
	if _, err := terraformBin(opts); err != nil {
		add("terraform_fmt_check", "SKIPPED", "terraform binary not available in the runner")
		add("terraform_validate", "SKIPPED", "terraform binary not available in the runner")
	} else {
		st, detail := runTerraform(ctx, opts, p, worktree)
		add("terraform_fmt_check", st[0], detail[0])
		add("terraform_validate", st[1], detail[1])
	}
	// 6. Re-evaluation on a new plan of the patched code.
	if opts.Reevaluate == nil {
		add("reevaluation", "SKIPPED", "no fresh plan of the patched code was provided")
	} else {
		pass, regressions, err := opts.Reevaluate(ctx)
		switch {
		case errors.Is(err, ErrPlanUnavailable):
			add("reevaluation", "SKIPPED", redact.Truncate(redact.String(err.Error()), 500))
		case err != nil:
			add("reevaluation", "FAIL", redact.Truncate(redact.String(err.Error()), 500))
		case !pass:
			add("reevaluation", "FAIL", "target policy does not PASS on the new plan")
		case len(regressions) > 0:
			add("reevaluation", "FAIL", "new FAIL results: "+strings.Join(regressions, ", "))
		default:
			add("reevaluation", "PASS", "target PASS, no regressions")
		}
	}
	p.State = StateValidated
	for _, s := range p.Steps {
		if s.Status == "FAIL" {
			p.State = StateRejected
			return
		}
	}
	for _, s := range p.Steps {
		if s.Status == "SKIPPED" {
			p.State = StateIncomplete
		}
	}
}

func passFail(ok bool) string {
	if ok {
		return "PASS"
	}
	return "FAIL"
}

func idempotent(p *Proposal, worktree string) bool {
	tmp, err := os.MkdirTemp("", "cspm-idem-")
	if err != nil {
		return false
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	if err := copyPatched(worktree, tmp, p.Files); err != nil {
		return false
	}
	dir, bucket, err := locate(tmp, p.TerraformAddress)
	if err != nil {
		return false
	}
	mod, before, err := load(dir, tmp)
	if err != nil {
		return false
	}
	if err := Templates[p.TemplateID].apply(mod, bucket); err != nil {
		return false
	}
	for _, path := range mod.order {
		if string(hclwrite.Format(mod.files[path].Bytes())) != before[path] {
			return false
		}
	}
	return true
}

// copyPatched copies the worktree's *.tf files and overlays the patched files.
func copyPatched(src, dst string, files []FileChange) error {
	// os.Root confines every read and write to its directory: a symlink in a
	// hostile repository cannot make the copy read or write outside the trees.
	sroot, err := os.OpenRoot(src)
	if err != nil {
		return err
	}
	defer func() { _ = sroot.Close() }()
	droot, err := os.OpenRoot(dst)
	if err != nil {
		return err
	}
	defer func() { _ = droot.Close() }()
	err = fs.WalkDir(sroot.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // links are never followed or copied
		}
		if d.IsDir() {
			if path == "." {
				return nil
			}
			if strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return droot.MkdirAll(filepath.FromSlash(path), 0o700)
		}
		if !strings.HasSuffix(path, ".tf") && !strings.HasSuffix(path, ".tf.json") && d.Name() != ".terraform.lock.hcl" {
			return nil
		}
		b, err := sroot.ReadFile(filepath.FromSlash(path))
		if err != nil {
			return err
		}
		return droot.WriteFile(filepath.FromSlash(path), b, 0o600)
	})
	if err != nil {
		return err
	}
	for _, f := range files {
		if err := droot.WriteFile(filepath.FromSlash(f.Path), []byte(f.After), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func terraformBin(opts ValidateOptions) (string, error) {
	bin := opts.TerraformBin
	if bin == "" {
		bin = "terraform"
	}
	return exec.LookPath(bin)
}

// tfRunner runs terraform on a copy of the module in a restricted environment:
// nothing inherited but PATH, fake static AWS credentials (real ones are never
// looked up), no metadata service, no checkpoint calls, no backend, and providers
// only from the configured filesystem mirror (no download, so no network use for
// providers). Every command has a timeout.
type tfRunner struct {
	bin, dir string
	env      []string
	timeout  time.Duration
}

// newTFRunner prepares tmp/module (a copy of worktree with files applied) and the
// CLI configuration that restricts provider installation to the mirror.
func newTFRunner(opts ValidateOptions, tmp, worktree string, files []FileChange) (*tfRunner, error) {
	bin, err := terraformBin(opts)
	if err != nil {
		return nil, fmt.Errorf("%w: terraform binary not available", ErrPlanUnavailable)
	}
	dir := filepath.Join(tmp, "module")
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, err
	}
	if err := copyPatched(worktree, dir, files); err != nil {
		return nil, fmt.Errorf("copy failed: %w", err)
	}
	r := &tfRunner{bin: bin, dir: dir, timeout: opts.Timeout}
	if r.timeout <= 0 {
		r.timeout = 2 * time.Minute
	}
	r.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "TF_IN_AUTOMATION=1", "CHECKPOINT_DISABLE=1",
		"AWS_ACCESS_KEY_ID=cspm-runner-not-a-key", "AWS_SECRET_ACCESS_KEY=cspm-runner-not-a-secret", "AWS_EC2_METADATA_DISABLED=true"}
	if opts.ProviderMirror != "" {
		cfg := filepath.Join(tmp, "terraform.rc")
		rc := fmt.Sprintf("provider_installation {\n  filesystem_mirror {\n    path = %q\n  }\n}\n", filepath.ToSlash(opts.ProviderMirror))
		if err := os.WriteFile(cfg, []byte(rc), 0o600); err != nil {
			return nil, err
		}
		r.env = append(r.env, "TF_CLI_CONFIG_FILE="+cfg)
	}
	if opts.PluginCache != "" {
		r.env = append(r.env, "TF_PLUGIN_CACHE_DIR="+opts.PluginCache, "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE=true")
	}
	for _, name := range sensitiveInputs(dir) {
		r.env = append(r.env, "TF_VAR_"+name+"="+SensitivePlaceholder)
	}
	return r, nil
}

// SensitivePlaceholder is the value the runner gives to sensitive root-module
// variables without a default. The importer drops sensitive values, so it cannot
// influence an evaluation; any other required variable is left unset (plan fails).
const SensitivePlaceholder = "cspm-placeholder-for-a-sensitive-input"

// sensitiveInputs lists root-module variables declared sensitive and without a default.
func sensitiveInputs(dir string) []string {
	var names []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	parser := hclparse.NewParser()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tf") {
			continue
		}
		f, diags := parser.ParseHCLFile(filepath.Join(dir, e.Name()))
		if diags.HasErrors() {
			continue
		}
		content, _, _ := f.Body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "variable", LabelNames: []string{"name"}}}})
		for _, b := range content.Blocks {
			attrs, _ := b.Body.JustAttributes()
			if _, hasDefault := attrs["default"]; hasDefault {
				continue
			}
			if a, ok := attrs["sensitive"]; ok {
				if v, d := a.Expr.Value(nil); !d.HasErrors() && v.Type() == cty.Bool && v.True() {
					names = append(names, b.Labels[0])
				}
			}
		}
	}
	sort.Strings(names)
	return names
}

func (r *tfRunner) cmd(ctx context.Context, args ...string) (*exec.Cmd, context.CancelFunc) {
	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	cmd := exec.CommandContext(cctx, r.bin, args...)
	cmd.Dir = r.dir
	cmd.Env = r.env
	return cmd, cancel
}

// run returns the combined output, redacted and truncated for display.
func (r *tfRunner) run(ctx context.Context, args ...string) (string, error) {
	cmd, cancel := r.cmd(ctx, args...)
	defer cancel()
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return redact.Truncate(redact.String(out.String()), 2000), err
}

// init installs providers from the mirror only.
func (r *tfRunner) init(ctx context.Context, mirror string) (string, error) {
	if mirror == "" {
		return "no provider mirror configured (the runner never downloads providers)", ErrPlanUnavailable
	}
	return r.run(ctx, "init", "-backend=false", "-input=false", "-no-color")
}

// runTerraform executes fmt -check and validate on a patched copy.
func runTerraform(ctx context.Context, opts ValidateOptions, p *Proposal, worktree string) ([2]string, [2]string) {
	st := [2]string{"FAIL", "FAIL"}
	detail := [2]string{}
	tmp, err := os.MkdirTemp("", "cspm-tf-")
	if err != nil {
		return st, [2]string{"temp dir", "temp dir"}
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	r, err := newTFRunner(opts, tmp, worktree, p.Files)
	if err != nil {
		return st, [2]string{err.Error(), err.Error()}
	}
	if out, err := r.run(ctx, "fmt", "-check", "-recursive"); err == nil {
		st[0] = "PASS"
	} else {
		detail[0] = out
	}
	if out, err := r.init(ctx, opts.ProviderMirror); err != nil {
		st[1], detail[1] = "SKIPPED", "terraform init (providers) unavailable in the restricted runner: "+out
		return st, detail
	}
	if out, err := r.run(ctx, "validate", "-no-color"); err == nil {
		st[1] = "PASS"
	} else {
		detail[1] = out
	}
	return st, detail
}

// PlanJSON plans a copy of the root module at worktree, with files applied (nil:
// the original code), in the restricted runner, and returns `terraform show -json`.
// Without terraform or a mirror it returns an error wrapping ErrPlanUnavailable.
// The configuration must plan without cloud access (no data sources that call AWS,
// no remote backend); otherwise terraform fails and the caller decides.
func PlanJSON(ctx context.Context, opts ValidateOptions, worktree string, files []FileChange) ([]byte, error) {
	tmp, err := os.MkdirTemp("", "cspm-plan-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(tmp) }()
	r, err := newTFRunner(opts, tmp, worktree, files)
	if err != nil {
		return nil, err
	}
	if out, err := r.init(ctx, opts.ProviderMirror); err != nil {
		return nil, fmt.Errorf("%w: terraform init: %s", ErrPlanUnavailable, out)
	}
	if out, err := r.run(ctx, "plan", "-input=false", "-lock=false", "-refresh=false", "-no-color", "-out=tfplan"); err != nil {
		return nil, fmt.Errorf("terraform plan: %s", out)
	}
	cmd, cancel := r.cmd(ctx, "show", "-json", "tfplan")
	defer cancel()
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("terraform show: %s", redact.Truncate(redact.String(errOut.String()), 2000))
	}
	return out.Bytes(), nil
}

// protectedChanged reports whether terraform/provider/backend/module blocks differ.
func protectedChanged(before, after string) bool {
	pick := func(src string) string {
		f, diags := hclwrite.ParseConfig([]byte(src), "x.tf", hcl.InitialPos)
		if diags.HasErrors() {
			return "PARSE_ERROR"
		}
		var b strings.Builder
		for _, blk := range f.Body().Blocks() {
			switch blk.Type() {
			case "terraform", "provider", "module", "backend":
				b.Write(blk.BuildTokens(nil).Bytes())
			}
		}
		return b.String()
	}
	return pick(before) != pick(after)
}

// Approve binds an approval to the patch hash and base SHA, with an expiry.
func Approve(p *Proposal, actor string, acknowledgeIncomplete bool, now time.Time, ttl time.Duration) error {
	switch {
	case p.State == StateValidated:
	case p.State == StateIncomplete && acknowledgeIncomplete:
	default:
		return ErrCannotApprove
	}
	exp := now.Add(ttl).UTC()
	p.State = StateApproved
	p.ApprovedBy = actor
	p.ApprovedPatchHash = p.PatchHash
	p.ApprovedBaseSHA = p.BaseSHA
	p.ApprovalExpiresAt = &exp
	return nil
}

// CheckPublish re-verifies everything right before publishing.
func CheckPublish(p *Proposal, currentBaseSHA string, now time.Time) error {
	switch {
	case p.State == StatePublished:
		return ErrAlreadyPublished
	case p.State != StateApproved:
		return ErrNotApproved
	case p.ApprovalExpiresAt == nil || now.After(*p.ApprovalExpiresAt):
		return ErrApprovalExpired
	case currentBaseSHA != p.ApprovedBaseSHA:
		p.State = StateDraft
		p.ApprovedBy, p.ApprovedPatchHash, p.ApprovedBaseSHA, p.ApprovalExpiresAt = "", "", "", nil
		return ErrBaseChanged
	case domain.HashBytes([]byte(p.Diff)) != p.ApprovedPatchHash:
		return ErrPatchChanged
	}
	return nil
}

func isSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	return strings.Trim(strings.ToLower(s), "0123456789abcdef") == ""
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
