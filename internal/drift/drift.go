// Package drift compares a Terraform baseline with observed live configuration.
// Drift is only concluded against a baseline confirmed as applied (commit,
// workspace, date, mapping); otherwise results are INTENT_VS_LIVE. Mapping from
// tf_address to live resource_key is explicit: a confirmed identifier or an
// operator selection, never a guess by name similarity or tags.
package drift

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

// State of one comparison (SPEC §11).
type State string

const (
	Match              State = "MATCH"
	Different          State = "DIFFERENT"
	Unknown            State = "UNKNOWN"
	Unmapped           State = "UNMAPPED"
	Ambiguous          State = "AMBIGUOUS"
	MissingConfirmed   State = "MISSING_CONFIRMED"
	UnmanagedCandidate State = "UNMANAGED_CANDIDATE"
)

// Mode of the whole comparison.
const (
	ModeDrift        = "DRIFT"
	ModeIntentVsLive = "INTENT_VS_LIVE"
)

// Comparator kinds.
type Comparator string

const (
	CmpEqual Comparator = "equal"
	CmpSet   Comparator = "set" // order-insensitive list
	CmpMap   Comparator = "map" // order-insensitive map
)

// FieldSpec is one entry of the per-type registry.
type FieldSpec struct {
	CanonicalPath    string     `json:"canonical_path"`
	TerraformSource  string     `json:"terraform_source"`
	LiveSource       string     `json:"live_source"`
	Comparator       Comparator `json:"comparator"`
	SecurityRelevant bool       `json:"security_relevant"`
	DefaultSemantics string     `json:"default_semantics"`
}

// TypeSpec lists the identifier and compared fields of a type.
type TypeSpec struct {
	Identifier string      `json:"identifier"`
	Global     bool        `json:"global"`
	Fields     []FieldSpec `json:"fields"`
}

// Registry starts with a small set of S3, EC2, RDS and IAM fields (SPEC §11).
var Registry = map[string]TypeSpec{
	"aws.s3.bucket": {Identifier: "name", Fields: []FieldSpec{
		{"public_access_block.block_public_acls", "aws_s3_bucket_public_access_block.block_public_acls", "s3:GetPublicAccessBlock", CmpEqual, true, "absent in baseline = not managed (UNKNOWN)"},
		{"public_access_block.ignore_public_acls", "aws_s3_bucket_public_access_block.ignore_public_acls", "s3:GetPublicAccessBlock", CmpEqual, true, "absent in baseline = not managed (UNKNOWN)"},
		{"public_access_block.block_public_policy", "aws_s3_bucket_public_access_block.block_public_policy", "s3:GetPublicAccessBlock", CmpEqual, true, "absent in baseline = not managed (UNKNOWN)"},
		{"public_access_block.restrict_public_buckets", "aws_s3_bucket_public_access_block.restrict_public_buckets", "s3:GetPublicAccessBlock", CmpEqual, true, "absent in baseline = not managed (UNKNOWN)"},
		{"versioning.status", "aws_s3_bucket_versioning.versioning_configuration.status", "s3:GetBucketVersioning", CmpEqual, true, "never enabled = Disabled"},
		{"encryption.sse_algorithm", "aws_s3_bucket_server_side_encryption_configuration / AWS default", "s3:GetBucketEncryption", CmpEqual, true, "no explicit configuration = AWS default AES256"},
		{"ownership.object_ownership", "aws_s3_bucket_ownership_controls.rule.object_ownership", "s3:GetBucketOwnershipControls", CmpEqual, true, "absent in baseline = not managed (UNKNOWN)"},
		{"tags", "aws_s3_bucket.tags_all", "s3:GetBucketTagging", CmpMap, false, "null = no tags"},
	}},
	"aws.ec2.instance": {Identifier: "instance_id", Fields: []FieldSpec{
		{"metadata_options.http_tokens", "aws_instance.metadata_options.http_tokens", "ec2:DescribeInstances", CmpEqual, true, "computed when not set (UNKNOWN in plan)"},
		{"metadata_options.http_endpoint", "aws_instance.metadata_options.http_endpoint", "ec2:DescribeInstances", CmpEqual, true, "computed when not set"},
		{"network.public_ip", "aws_instance.associate_public_ip_address", "ec2:DescribeInstances", CmpEqual, true, "computed from subnet when not set"},
		{"tags", "aws_instance.tags_all", "ec2:DescribeInstances", CmpMap, false, "null = no tags"},
	}},
	"aws.rds.instance": {Identifier: "identifier", Fields: []FieldSpec{
		{"publicly_accessible", "aws_db_instance.publicly_accessible", "rds:DescribeDBInstances", CmpEqual, true, "provider default false"},
		{"storage_encrypted", "aws_db_instance.storage_encrypted", "rds:DescribeDBInstances", CmpEqual, true, "provider default false"},
		{"deletion_protection", "aws_db_instance.deletion_protection", "rds:DescribeDBInstances", CmpEqual, true, "provider default false"},
		{"backup_retention_period", "aws_db_instance.backup_retention_period", "rds:DescribeDBInstances", CmpEqual, true, "computed when not set"},
		{"tags", "aws_db_instance.tags_all", "rds:DescribeDBInstances", CmpMap, false, "null = no tags"},
	}},
	"aws.iam.role": {Identifier: "role_name", Global: true, Fields: []FieldSpec{
		{"permissions_boundary_arn", "aws_iam_role.permissions_boundary", "iam:GetRole", CmpEqual, true, "null = no boundary"},
		{"attached_policy_arns", "aws_iam_role_policy_attachment.policy_arn", "iam:ListAttachedRolePolicies", CmpSet, true, "only attachments in the plan"},
	}},
}

// Mapping links a planned resource to a live resource.
type Mapping struct {
	TFAddress  string `json:"tf_address"`
	LiveKey    string `json:"live_key"`
	VerifiedBy string `json:"verified_by"` // identifier | operator
}

// Confirmation states that the baseline was applied.
type Confirmation struct {
	Commit    string    `json:"commit"`
	Workspace string    `json:"workspace"`
	AppliedAt time.Time `json:"applied_at"`
	AccountID string    `json:"account_id"`
}

// Valid reports whether the confirmation is complete.
func (c *Confirmation) Valid() bool {
	return c != nil && len(c.Commit) >= 7 && c.Workspace != "" && !c.AppliedAt.IsZero() && c.AccountID != ""
}

// Baseline is a normalized Terraform snapshot plus its confirmation.
type Baseline struct {
	Resources    []domain.Resource
	Confirmation *Confirmation
	Region       string
}

// Observed is a normalized live snapshot with its coverage.
type Observed struct {
	AccountID string
	Resources []domain.Resource
	Coverage  domain.Coverage
}

// Diff is one result row.
type Diff struct {
	TFAddress        string `json:"tf_address,omitempty"`
	LiveKey          string `json:"live_key,omitempty"`
	ResourceType     string `json:"resource_type"`
	FieldPath        string `json:"field_path,omitempty"`
	State            State  `json:"state"`
	BaselineValue    any    `json:"baseline_value,omitempty"`
	ObservedValue    any    `json:"observed_value,omitempty"`
	SecurityRelevant bool   `json:"security_relevant"`
	Mode             string `json:"mode"`
	VerifiedBy       string `json:"verified_by,omitempty"`
	Replace          bool   `json:"replace,omitempty"`
	Reason           string `json:"reason,omitempty"`
}

// Result of a comparison.
type Result struct {
	Mode     string    `json:"mode"`
	Diffs    []Diff    `json:"diffs"`
	Mappings []Mapping `json:"mappings"`
}

// Compare implements DriftEngine.Compare (SPEC §4). operator holds explicit mappings.
func Compare(ctx context.Context, base Baseline, obs Observed, operator []Mapping) (Result, error) {
	mode := ModeIntentVsLive
	if base.Confirmation.Valid() && base.Confirmation.AccountID == obs.AccountID {
		mode = ModeDrift
	}
	res := Result{Mode: mode, Diffs: []Diff{}, Mappings: []Mapping{}}
	live := map[string]*domain.Resource{}
	for i := range obs.Resources {
		live[obs.Resources[i].Key] = &obs.Resources[i]
	}
	type target struct {
		tf      *domain.Resource
		matches []string
		by      string
		reason  string
	}
	var targets []*target
	opByAddr := map[string][]string{}
	for _, m := range operator {
		opByAddr[m.TFAddress] = append(opByAddr[m.TFAddress], m.LiveKey)
	}
	for i := range base.Resources {
		tf := &base.Resources[i]
		spec, ok := Registry[tf.Type]
		if !ok || tf.Terraform == nil {
			continue
		}
		t := &target{tf: tf}
		if keys, ok := opByAddr[tf.Terraform.Address]; ok {
			t.by = "operator"
			for _, k := range keys {
				l, ok := live[k]
				switch {
				case !ok:
					t.reason = "MAPPED_KEY_NOT_IN_SNAPSHOT"
				case l.Type != tf.Type:
					t.reason = "INCOMPATIBLE_TYPES"
				case !spec.Global && l.Region != tf.Region:
					t.reason = "DIFFERENT_REGION"
				default:
					t.matches = append(t.matches, k)
				}
			}
		} else {
			t.by = "identifier"
			id, known := ident(tf, spec)
			if !known {
				t.reason = "IDENTIFIER_UNKNOWN_IN_PLAN"
			} else {
				for _, l := range obs.Resources {
					if l.Type != tf.Type || (!spec.Global && l.Region != tf.Region) {
						continue
					}
					if lid, ok := ident(&l, spec); ok && lid == id {
						t.matches = append(t.matches, l.Key)
					}
				}
			}
		}
		targets = append(targets, t)
	}
	// A live resource claimed by more than one planned resource is ambiguous for all of them.
	claims := map[string]int{}
	for _, t := range targets {
		for _, k := range t.matches {
			claims[k]++
		}
	}
	mapped := map[string]bool{}
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		tf := t.tf
		spec := Registry[tf.Type]
		d := Diff{TFAddress: tf.Terraform.Address, ResourceType: tf.Type, Mode: mode, VerifiedBy: t.by, Replace: tf.Terraform.Replace}
		switch {
		case len(t.matches) > 1 || (len(t.matches) == 1 && claims[t.matches[0]] > 1):
			d.State, d.Reason = Ambiguous, "MULTIPLE_CANDIDATES"
			for _, k := range t.matches {
				mapped[k] = true
			}
			res.Diffs = append(res.Diffs, d)
			continue
		case len(t.matches) == 0:
			d.VerifiedBy = ""
			if t.reason == "" && inventoryComplete(obs.Coverage, tf.Type, tf.Region, spec.Global) {
				d.State, d.Reason = MissingConfirmed, "NOT_FOUND_IN_COMPLETE_INVENTORY"
			} else {
				d.State = Unmapped
				d.Reason = t.reason
				if d.Reason == "" {
					d.Reason = "INVENTORY_INCOMPLETE"
				}
			}
			res.Diffs = append(res.Diffs, d)
			continue
		}
		l := live[t.matches[0]]
		mapped[l.Key] = true
		res.Mappings = append(res.Mappings, Mapping{TFAddress: tf.Terraform.Address, LiveKey: l.Key, VerifiedBy: t.by})
		for _, f := range spec.Fields {
			fd := d
			fd.LiveKey = l.Key
			fd.FieldPath = f.CanonicalPath
			fd.SecurityRelevant = f.SecurityRelevant
			bs, os := tf.FieldStates[f.CanonicalPath], l.FieldStates[f.CanonicalPath]
			if bs != domain.FieldKnown || os != domain.FieldKnown {
				fd.State = Unknown
				fd.Reason = fmt.Sprintf("BASELINE_%s_OBSERVED_%s", stateOr(bs), stateOr(os))
				res.Diffs = append(res.Diffs, fd)
				continue
			}
			bv, _ := normalize.GetPath(tf.Attributes, f.CanonicalPath)
			ov, _ := normalize.GetPath(l.Attributes, f.CanonicalPath)
			fd.BaselineValue, fd.ObservedValue = bv, ov
			if equal(f.Comparator, bv, ov) {
				fd.State = Match
			} else {
				fd.State = Different
			}
			res.Diffs = append(res.Diffs, fd)
		}
	}
	// Live resources no planned resource maps to are candidates, only with complete inventory.
	for _, l := range obs.Resources {
		spec, ok := Registry[l.Type]
		if !ok || mapped[l.Key] {
			continue
		}
		if inventoryComplete(obs.Coverage, l.Type, l.Region, spec.Global) && regionInBaseline(base, l, spec.Global) {
			res.Diffs = append(res.Diffs, Diff{LiveKey: l.Key, ResourceType: l.Type, State: UnmanagedCandidate, Mode: mode, Reason: "NO_PLANNED_RESOURCE_MAPS_TO_IT"})
		}
	}
	sort.SliceStable(res.Diffs, func(i, j int) bool {
		a, b := res.Diffs[i], res.Diffs[j]
		if a.TFAddress != b.TFAddress {
			return a.TFAddress < b.TFAddress
		}
		if a.LiveKey != b.LiveKey {
			return a.LiveKey < b.LiveKey
		}
		return a.FieldPath < b.FieldPath
	})
	return res, nil
}

func regionInBaseline(b Baseline, l domain.Resource, global bool) bool {
	if global || b.Region == "" {
		return true
	}
	return l.Region == b.Region
}

func ident(r *domain.Resource, spec TypeSpec) (string, bool) {
	if r.FieldStates[spec.Identifier] != domain.FieldKnown {
		return "", false
	}
	v, ok := normalize.GetPath(r.Attributes, spec.Identifier)
	s, isStr := v.(string)
	return s, ok && isStr && s != ""
}

func stateOr(s domain.FieldState) string {
	if s == "" {
		return "ABSENT"
	}
	return string(s)
}

func inventoryComplete(cov domain.Coverage, typ, region string, global bool) bool {
	collector := ""
	switch typ {
	case "aws.s3.bucket":
		collector = "aws.s3"
	case "aws.ec2.instance":
		collector = "aws.ec2"
	case "aws.rds.instance":
		collector = "aws.rds"
	case "aws.iam.role":
		collector = "aws.iam"
	}
	if global || collector == "aws.s3" {
		return cov.CompleteFor(collector, "global") && (collector != "aws.s3" || cov.CompleteFor(collector, region))
	}
	return cov.CompleteFor(collector, region)
}

func equal(c Comparator, a, b any) bool {
	na, nb := canon(a), canon(b)
	switch c {
	case CmpSet:
		la, lb := toSorted(na), toSorted(nb)
		return reflect.DeepEqual(la, lb)
	default:
		return reflect.DeepEqual(na, nb)
	}
}

// canon converts values to JSON-equivalent forms so typed and decoded values compare equal.
func canon(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

func toSorted(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		out = append(out, fmt.Sprint(x))
	}
	sort.Strings(out)
	return out
}

// FieldResources turns field-level diffs into cspm.drift.field resources for DRIFT-01.
func FieldResources(res Result) []domain.Resource {
	var out []domain.Resource
	for _, d := range res.Diffs {
		if d.FieldPath == "" {
			continue
		}
		key := "drift:" + d.TFAddress + "|" + d.LiveKey + "|" + d.FieldPath
		k := domain.FieldKnown
		out = append(out, domain.Resource{
			Key: key, Provider: "cspm", Type: "cspm.drift.field", NativeID: key, Name: d.TFAddress + " " + d.FieldPath,
			Attributes: map[string]any{"state": string(d.State), "security_relevant": d.SecurityRelevant,
				"baseline_confirmed": res.Mode == ModeDrift, "field_path": d.FieldPath, "tf_address": d.TFAddress, "live_key": d.LiveKey},
			FieldStates: map[string]domain.FieldState{"state": k, "security_relevant": k, "baseline_confirmed": k, "field_path": k},
		})
	}
	return out
}
