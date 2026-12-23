// Package config loads the organization baseline and process configuration.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
	"cloud-security-scanner/policies"
)

// Baseline is the organization's declared intent. It is separate from the
// observed state: rules compare the two and report which one they used.
type Baseline struct {
	SchemaVersion                   string   `json:"schema_version"`
	Name                            string   `json:"name"`
	Description                     string   `json:"description"`
	DefaultVisibility               string   `json:"default_visibility"` // undeclared | private
	RequireOwnerTag                 bool     `json:"require_owner_tag"`
	OwnerTagKey                     string   `json:"owner_tag_key"`
	AccountPublicAccessBlockReq     bool     `json:"account_public_access_block_required"`
	ApprovedIngressCIDRs            []string `json:"approved_ingress_cidrs"`
	AllowedS3Encryption             []string `json:"allowed_s3_encryption"`
	RequireBoundaryRolePathPrefixes []string `json:"require_boundary_role_path_prefixes"`
	AllowedTrustPrincipalTypes      []string `json:"allowed_trust_principal_types"`
	TrustedAccountIDs               []string `json:"trusted_account_ids"`
	MinBackupRetentionDays          *int     `json:"min_backup_retention_days"`
	MinPasswordLength               *int     `json:"min_password_length"`
	MinPasswordReusePrevention      *int     `json:"min_password_reuse_prevention"`
	MaxAccessKeyAgeDays             *int     `json:"max_access_key_age_days"`
	EKSRequiredLogTypes             []string `json:"eks_required_log_types"`
	DeletionProtection              string   `json:"deletion_protection"` // all | critical_only | none
	DesignatedTrails                []string `json:"designated_trails"`
	RequireMultiRegionTrail         bool     `json:"require_multi_region_trail"`
	RequireLogFileValidation        bool     `json:"require_log_file_validation"`
	RequiredCollectors              []string `json:"required_collectors"`
	SensitiveResourceKeys           []string `json:"sensitive_resource_keys"`
	PrivateResourceKeys             []string `json:"private_resource_keys"`
	CriticalResourceKeys            []string `json:"critical_resource_keys"`
	// Kubernetes (E1): namespaces whose workloads are not evaluated, and the
	// subjects allowed to hold cluster-admin ("Group:system:masters",
	// "User:name", "ServiceAccount:namespace/name").
	KubernetesSystemNamespaces []string `json:"kubernetes_system_namespaces"`
	KubernetesAdminSubjects    []string `json:"kubernetes_admin_subjects"`
	// OrganizationPolicies are SCPs and RCPs supplied by the account owner (the scanner
	// does not read AWS Organizations). Each inner list is one level of the
	// organization (root, OUs, account); at every level some policy must allow.
	OrganizationPolicies *OrganizationPolicies `json:"organization_policies,omitempty"`
}

// OrganizationPolicies holds policy documents by organization level.
type OrganizationPolicies struct {
	ServiceControlPolicies  [][]map[string]any `json:"service_control_policies"`
	ResourceControlPolicies [][]map[string]any `json:"resource_control_policies"`
}

// OrgStatements returns the supplied SCPs and RCPs as statements (nil when a
// kind was not supplied).
func (b *Baseline) OrgStatements() (scps, rcps [][]iampolicy.Statement) {
	if b == nil || b.OrganizationPolicies == nil {
		return nil, nil
	}
	conv := func(levels [][]map[string]any) [][]iampolicy.Statement {
		if levels == nil {
			return nil
		}
		out := make([][]iampolicy.Statement, 0, len(levels))
		for _, lvl := range levels {
			var st []iampolicy.Statement
			for _, doc := range lvl {
				st = append(st, iampolicy.Statements(doc)...)
			}
			out = append(out, st)
		}
		return out
	}
	return conv(b.OrganizationPolicies.ServiceControlPolicies), conv(b.OrganizationPolicies.ResourceControlPolicies)
}

// DefaultBaseline returns the embedded default baseline.
func DefaultBaseline() (*Baseline, error) {
	f, err := policies.Catalog.Open("catalog/baseline.default.json")
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return ReadBaseline(f)
}

// LoadBaseline reads a baseline file, or the default when path is empty.
func LoadBaseline(path string) (*Baseline, error) {
	if path == "" {
		return DefaultBaseline()
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open baseline: %w", err)
	}
	defer func() { _ = f.Close() }()
	return ReadBaseline(f)
}

// ReadBaseline decodes and validates a baseline strictly (unknown fields rejected).
func ReadBaseline(r io.Reader) (*Baseline, error) {
	var b Baseline
	dec := json.NewDecoder(io.LimitReader(r, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return nil, fmt.Errorf("decode baseline: %w", err)
	}
	if b.SchemaVersion != "1" {
		return nil, errors.New("baseline schema_version must be \"1\"")
	}
	if b.OwnerTagKey == "" {
		b.OwnerTagKey = "owner"
	}
	switch b.DefaultVisibility {
	case "", "undeclared":
		b.DefaultVisibility = "undeclared"
	case "private":
	default:
		return nil, fmt.Errorf("invalid default_visibility %q", b.DefaultVisibility)
	}
	switch b.DeletionProtection {
	case "", "critical_only":
		b.DeletionProtection = "critical_only"
	case "all", "none":
	default:
		return nil, fmt.Errorf("invalid deletion_protection %q", b.DeletionProtection)
	}
	if len(b.AllowedTrustPrincipalTypes) == 0 {
		b.AllowedTrustPrincipalTypes = []string{"Service"}
	}
	if b.KubernetesSystemNamespaces == nil {
		b.KubernetesSystemNamespaces = []string{"kube-system", "kube-public", "kube-node-lease", "local-path-storage"}
	}
	if op := b.OrganizationPolicies; op != nil {
		for _, levels := range [][][]map[string]any{op.ServiceControlPolicies, op.ResourceControlPolicies} {
			for i, lvl := range levels {
				if len(lvl) == 0 {
					return nil, fmt.Errorf("organization_policies: level %d has no policy (every level needs at least the full-access policy)", i)
				}
				for _, doc := range lvl {
					if len(iampolicy.Statements(doc)) == 0 {
						return nil, fmt.Errorf("organization_policies: level %d has a policy without statements", i)
					}
				}
			}
		}
	}
	if b.KubernetesAdminSubjects == nil {
		b.KubernetesAdminSubjects = []string{"Group:system:masters", "Group:kubeadm:cluster-admins"}
	}
	return &b, nil
}

// Declarations derived from tags and baseline lists for one resource.
type Declarations struct {
	Private     bool
	Public      bool
	Critical    bool
	Criticality string // "" when undeclared
	Sensitive   bool
}

// Declare reads intent tags (cspm:*) and baseline key lists.
func (b *Baseline) Declare(r domain.Resource) Declarations {
	d := Declarations{}
	tags := r.Tags
	switch strings.ToLower(tags[domain.TagVisibility]) {
	case "private":
		d.Private = true
	case "public":
		d.Public = true
	default:
		d.Private = b.DefaultVisibility == "private" || contains(b.PrivateResourceKeys, r.Key)
	}
	d.Criticality = strings.ToLower(tags[domain.TagCriticality])
	if contains(b.CriticalResourceKeys, r.Key) {
		d.Criticality = "critical"
	}
	d.Critical = d.Criticality == "critical"
	d.Sensitive = strings.ToLower(tags[domain.TagClassification]) == "sensitive" || contains(b.SensitiveResourceKeys, r.Key)
	return d
}

// RequiresBoundary reports whether a role must have a permissions boundary.
func (b *Baseline) RequiresBoundary(r domain.Resource) bool {
	if strings.EqualFold(r.Tags[domain.TagRequireBoundary], "true") {
		return true
	}
	p, _ := r.Attributes["path"].(string)
	for _, pre := range b.RequireBoundaryRolePathPrefixes {
		if pre != "" && strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

// RequiresDeletionProtection applies the baseline mode to a resource.
func (b *Baseline) RequiresDeletionProtection(d Declarations) bool {
	switch b.DeletionProtection {
	case "all":
		return true
	case "none":
		return false
	}
	return d.Critical
}

// SystemNamespace reports whether a Kubernetes namespace is listed as a system namespace.
func (b *Baseline) SystemNamespace(ns string) bool { return contains(b.KubernetesSystemNamespaces, ns) }

// CollectorRequired reports whether the collector is listed as required.
func (b *Baseline) CollectorRequired(collector string) bool {
	return contains(b.RequiredCollectors, collector)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
