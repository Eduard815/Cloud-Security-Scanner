package remediate

// Unit tests of the restricted Terraform runner that need no Terraform binary,
// plus one test that runs the real binary and provider when this machine has them
// (CSPM_TF_PROVIDER_MIRROR and terraform on PATH); otherwise it reports itself skipped.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSensitiveInputsGetPlaceholderOthersDoNot(t *testing.T) {
	dir := t.TempDir()
	src := `variable "db_password" {
  type      = string
  sensitive = true
}
variable "api_token" {
  sensitive = true
  default   = "x"
}
variable "region" {
  type = string
}
variable "flag" {
  sensitive = false
}
`
	if err := os.WriteFile(filepath.Join(dir, "vars.tf"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := sensitiveInputs(dir); !reflect.DeepEqual(got, []string{"db_password"}) {
		t.Fatalf("only sensitive variables without a default get a placeholder: %v", got)
	}
}

func TestReevaluationUnavailableIsSkippedNotFailed(t *testing.T) {
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	for _, c := range []struct {
		err   error
		step  string
		state State
	}{
		{fmt.Errorf("%w: the original code does not plan", ErrPlanUnavailable), "SKIPPED", StateIncomplete},
		{errors.New("the patched code does not plan"), "FAIL", StateRejected},
	} {
		p, err := Propose(context.Background(), req(dir, "S3-01", "s3-block-public-access", "aws_s3_bucket.customer_data"))
		if err != nil {
			t.Fatal(err)
		}
		Validate(context.Background(), p, dir, ValidateOptions{TerraformBin: "definitely-not-terraform-xyz",
			Reevaluate: func(context.Context) (bool, []string, error) { return false, nil, c.err }})
		got := ""
		for _, s := range p.Steps {
			if s.Name == "reevaluation" {
				got = s.Status
			}
		}
		if got != c.step || p.State != c.state {
			t.Errorf("%v: reevaluation %s, state %s; want %s, %s", c.err, got, p.State, c.step, c.state)
		}
	}
}

func TestPlanWithoutMirrorIsUnavailable(t *testing.T) {
	_, err := PlanJSON(context.Background(), ValidateOptions{TerraformBin: "definitely-not-terraform-xyz"}, t.TempDir(), nil)
	if !errors.Is(err, ErrPlanUnavailable) {
		t.Fatalf("no terraform: want ErrPlanUnavailable, got %v", err)
	}
	if bin, err := exec.LookPath("terraform"); err == nil {
		_, err := PlanJSON(context.Background(), ValidateOptions{TerraformBin: bin}, t.TempDir(), nil)
		if !errors.Is(err, ErrPlanUnavailable) {
			t.Fatalf("no mirror: want ErrPlanUnavailable (never download providers), got %v", err)
		}
	}
}

// Real terraform: the lab module plans offline from the mirror only, the sensitive
// input gets the placeholder, and the patched code plans the fixed value.
func TestPlanJSONWithRealTerraform(t *testing.T) {
	mirror := os.Getenv("CSPM_TF_PROVIDER_MIRROR")
	if _, err := exec.LookPath("terraform"); err != nil || mirror == "" {
		t.Skip("terraform on PATH and CSPM_TF_PROVIDER_MIRROR are needed (NOT RUN here)")
	}
	dir := copyDir(t, filepath.Join(lab, "terraform", "offline-only", "golden-web"))
	p, err := Propose(context.Background(), req(dir, "S3-04", "s3-versioning", "aws_s3_bucket.customer_data"))
	if err != nil {
		t.Fatal(err)
	}
	opts := ValidateOptions{ProviderMirror: mirror, PluginCache: os.Getenv("TF_PLUGIN_CACHE_DIR")}
	status := func(files []FileChange) string {
		t.Helper()
		raw, err := PlanJSON(context.Background(), opts, dir, files)
		if err != nil {
			t.Fatal(err)
		}
		var plan struct {
			PlannedValues struct {
				RootModule struct {
					Resources []struct {
						Address string         `json:"address"`
						Values  map[string]any `json:"values"`
					} `json:"resources"`
				} `json:"root_module"`
			} `json:"planned_values"`
		}
		if err := json.Unmarshal(raw, &plan); err != nil {
			t.Fatal(err)
		}
		for _, r := range plan.PlannedValues.RootModule.Resources {
			if r.Address == "aws_s3_bucket_versioning.customer_data" {
				b, _ := json.Marshal(r.Values["versioning_configuration"])
				return string(b)
			}
		}
		t.Fatal("versioning resource missing from the plan")
		return ""
	}
	if before := status(nil); !strings.Contains(before, "Suspended") {
		t.Fatalf("original plan: %s", before)
	}
	if after := status(p.Files); !strings.Contains(after, "Enabled") {
		t.Fatalf("patched plan: %s", after)
	}
}
