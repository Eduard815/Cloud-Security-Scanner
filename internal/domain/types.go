// Package domain holds the canonical model shared by every module: resources,
// field states, evaluation results, findings, relations and scan lifecycle.
// It has no I/O and no dependencies outside the standard library.
package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SchemaVersion is the version of the canonical resource schema and of the
// policy input contract (SPEC §5, §8).
const SchemaVersion = "1"

// Status is the outcome of one policy evaluation on one resource.
type Status string

const (
	StatusPass          Status = "PASS"
	StatusFail          Status = "FAIL"
	StatusUnknown       Status = "UNKNOWN"
	StatusNotApplicable Status = "NOT_APPLICABLE"
	StatusError         Status = "ERROR"
)

// AllStatuses lists the five result states in display order.
var AllStatuses = []Status{StatusPass, StatusFail, StatusUnknown, StatusNotApplicable, StatusError}

// Valid reports whether s is one of the five allowed states.
func (s Status) Valid() bool {
	switch s {
	case StatusPass, StatusFail, StatusUnknown, StatusNotApplicable, StatusError:
		return true
	}
	return false
}

// FieldState says what is known about one attribute of a resource.
// Absent never means false: an attribute that was not observed is UNKNOWN.
type FieldState string

const (
	FieldKnown         FieldState = "KNOWN"
	FieldUnknown       FieldState = "UNKNOWN"
	FieldRedacted      FieldState = "REDACTED"
	FieldNotApplicable FieldState = "NOT_APPLICABLE"
	FieldError         FieldState = "ERROR"
)

// Valid reports whether f is an allowed field state.
func (f FieldState) Valid() bool {
	switch f {
	case FieldKnown, FieldUnknown, FieldRedacted, FieldNotApplicable, FieldError:
		return true
	}
	return false
}

// Severity of a policy.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// Weight returns S in the priority formula (Low 1 … Critical 4); 0 if invalid.
func (s Severity) Weight() int {
	switch s {
	case SeverityLow:
		return 1
	case SeverityMedium:
		return 2
	case SeverityHigh:
		return 3
	case SeverityCritical:
		return 4
	}
	return 0
}

// ParseSeverity accepts any casing.
func ParseSeverity(v string) (Severity, error) {
	s := Severity(strings.ToLower(strings.TrimSpace(v)))
	if s.Weight() == 0 {
		return "", fmt.Errorf("invalid severity %q", v)
	}
	return s, nil
}

// RelationState qualifies the evidence behind a graph relation.
type RelationState string

const (
	RelObserved RelationState = "OBSERVED"
	RelInferred RelationState = "INFERRED"
	RelUnknown  RelationState = "UNKNOWN"
)

// Confidence of a finding or a potential path.
type Confidence string

const (
	ConfidenceHigh   Confidence = "HIGH"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceLow    Confidence = "LOW"
)

// Rank orders confidences: HIGH 3, MEDIUM 2, LOW 1.
func (c Confidence) Rank() int {
	switch c {
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	case ConfidenceLow:
		return 1
	}
	return 0
}

// ScanStatus is the scan lifecycle (SPEC §6). Graph state is tracked separately.
type ScanStatus string

const (
	ScanQueued      ScanStatus = "QUEUED"
	ScanCollecting  ScanStatus = "COLLECTING"
	ScanNormalizing ScanStatus = "NORMALIZING"
	ScanEvaluating  ScanStatus = "EVALUATING"
	ScanPublishing  ScanStatus = "PUBLISHING"
	ScanCompleted   ScanStatus = "COMPLETED"
	ScanPartial     ScanStatus = "PARTIAL"
	ScanFailed      ScanStatus = "FAILED"
	ScanCancelled   ScanStatus = "CANCELLED"
)

// Terminal reports whether no further transition is possible.
func (s ScanStatus) Terminal() bool {
	switch s {
	case ScanCompleted, ScanPartial, ScanFailed, ScanCancelled:
		return true
	}
	return false
}

// GraphState of the projection of a snapshot.
type GraphState string

const (
	GraphPending GraphState = "PENDING"
	GraphReady   GraphState = "READY"
	GraphError   GraphState = "ERROR"
)

// Lifecycle of a finding across snapshots (SPEC §10).
type Lifecycle string

const (
	LifecycleNew           Lifecycle = "NEW"
	LifecyclePersisting    Lifecycle = "PERSISTING"
	LifecycleResolved      Lifecycle = "RESOLVED"
	LifecycleNotReassessed Lifecycle = "NOT_REASSESSED"
)

// CoverageStatus of one collector in one region.
type CoverageStatus string

const (
	CoverageComplete    CoverageStatus = "COMPLETE"
	CoveragePartial     CoverageStatus = "PARTIAL"
	CoverageDenied      CoverageStatus = "DENIED"
	CoverageError       CoverageStatus = "ERROR"
	CoverageUnsupported CoverageStatus = "UNSUPPORTED"
	CoverageSkipped     CoverageStatus = "SKIPPED"
)

// Provenance records where a resource came from. Only metadata, never the raw payload.
type Provenance struct {
	Collector     string    `json:"collector"`
	Operation     string    `json:"operation"`
	ObservedAt    time.Time `json:"observed_at"`
	SchemaVersion string    `json:"schema_version"`
}

// TerraformMeta is kept for resources imported from a plan.
type TerraformMeta struct {
	Address      string   `json:"address"`
	Mode         string   `json:"mode"`
	ProviderName string   `json:"provider_name"`
	SourceType   string   `json:"source_type"`
	Actions      []string `json:"actions"`
	Replace      bool     `json:"replace"`
}

// Resource is the canonical, sanitized representation of one cloud or IaC object.
// Attributes contain only allow-listed fields; FieldStates is keyed by dotted path.
type Resource struct {
	Key         string                `json:"resource_key"`
	Provider    string                `json:"provider"`
	ScopeID     string                `json:"scope_id"`
	Region      string                `json:"region"`
	Type        string                `json:"type"`
	NativeID    string                `json:"native_id"`
	Name        string                `json:"name"`
	Attributes  map[string]any        `json:"attributes"`
	FieldStates map[string]FieldState `json:"field_states"`
	Tags        map[string]string     `json:"tags,omitempty"`
	Derived     []string              `json:"derived_fields,omitempty"`
	Terraform   *TerraformMeta        `json:"terraform,omitempty"`
	Provenance  Provenance            `json:"provenance"`
	Hash        string                `json:"hash"`
}

// ComputeHash returns a stable hash of the security-relevant content of r.
func (r *Resource) ComputeHash() string {
	payload := struct {
		Key         string                `json:"k"`
		Type        string                `json:"t"`
		Attributes  map[string]any        `json:"a"`
		FieldStates map[string]FieldState `json:"f"`
		Tags        map[string]string     `json:"g"`
	}{r.Key, r.Type, r.Attributes, r.FieldStates, r.Tags}
	b, _ := json.Marshal(payload) // maps marshal with sorted keys: deterministic
	return HashBytes(b)
}

// ResourceKey builds the canonical identity: provider + scope + region + type + native id.
// IAM and account-level objects use region "global".
func ResourceKey(provider, scopeID, region, typ, nativeID string) string {
	if region == "" {
		region = "global"
	}
	return strings.Join([]string{provider, scopeID, region, typ, nativeID}, ":")
}

// TerraformKey builds the identity of a planned resource: repository/workspace + full address.
func TerraformKey(workspace, address string) string {
	return "terraform:" + workspace + ":" + address
}

// RawRecord is what collectors and importers hand to the normalizer. Data is
// already shaped as canonical attributes; the normalizer enforces the allowlist
// and types. Hints say which paths are unknown, redacted or failed.
type RawRecord struct {
	Provider    string            `json:"provider"`
	ScopeID     string            `json:"scope_id"`
	Region      string            `json:"region"`
	Type        string            `json:"type"`
	NativeID    string            `json:"native_id"`
	Name        string            `json:"name"`
	Key         string            `json:"resource_key,omitempty"`
	Data        map[string]any    `json:"data"`
	Unknown     []string          `json:"unknown,omitempty"`
	Redacted    []string          `json:"redacted,omitempty"`
	NotApplic   []string          `json:"not_applicable,omitempty"`
	Derived     []string          `json:"derived,omitempty"` // values computed by the scanner, not read directly
	FieldErrors map[string]string `json:"field_errors,omitempty"`
	Terraform   *TerraformMeta    `json:"terraform,omitempty"`
	Collector   string            `json:"collector"`
	Operation   string            `json:"operation"`
	ObservedAt  time.Time         `json:"observed_at"`
}

// CoverageEntry tells what a collector could and could not read.
type CoverageEntry struct {
	Collector string         `json:"collector"`
	Region    string         `json:"region"`
	Status    CoverageStatus `json:"status"`
	Pages     int            `json:"pages"`
	Count     int            `json:"count"`
	ErrorCode string         `json:"error_code,omitempty"`
	Detail    string         `json:"detail,omitempty"`
	Required  bool           `json:"required"`
}

// Coverage is the full set of coverage entries for a scan.
type Coverage []CoverageEntry

// Complete reports whether every entry is COMPLETE (unsupported types do not make it partial).
func (c Coverage) Complete() bool {
	for _, e := range c {
		if e.Status != CoverageComplete && e.Status != CoverageUnsupported && e.Status != CoverageSkipped {
			return false
		}
	}
	return true
}

// CompleteFor reports whether the collector is COMPLETE for the region.
func (c Coverage) CompleteFor(collector, region string) bool {
	found := false
	for _, e := range c {
		if e.Collector == collector && (e.Region == region || e.Region == "global" || region == "") {
			found = true
			if e.Status != CoverageComplete {
				return false
			}
		}
	}
	return found
}

// Sorted returns a copy sorted by collector then region.
func (c Coverage) Sorted() Coverage {
	out := append(Coverage(nil), c...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Collector != out[j].Collector {
			return out[i].Collector < out[j].Collector
		}
		return out[i].Region < out[j].Region
	})
	return out
}

// Evaluation is the result of one policy on one resource.
type Evaluation struct {
	PolicyID              string         `json:"policy_id"`
	PolicyVersion         int            `json:"policy_version"`
	ResourceKey           string         `json:"resource_key"`
	ResourceType          string         `json:"resource_type"`
	Status                Status         `json:"status"`
	ReasonCode            string         `json:"reason_code"`
	Severity              Severity       `json:"severity"`
	Evidence              map[string]any `json:"evidence,omitempty"`
	Fields                []string       `json:"fields,omitempty"`
	MissingFields         []string       `json:"missing_fields,omitempty"`
	RemediationTemplateID string         `json:"remediation_template_id,omitempty"`
	CoverageRule          bool           `json:"coverage_rule,omitempty"`
}

// ScoreRange is a priority with its interval when inputs are missing.
type ScoreRange struct {
	Min     int            `json:"min"`
	Max     int            `json:"max"`
	Factors map[string]Int `json:"factors"`
	Formula string         `json:"formula"`
	Version string         `json:"version"`
}

// Int is an interval of integers; Min == Max when the factor is known.
type Int struct {
	Min   int  `json:"min"`
	Max   int  `json:"max"`
	Known bool `json:"known"`
}

// Exact returns a known interval.
func Exact(v int) Int { return Int{Min: v, Max: v, Known: true} }

// Range returns an unknown interval.
func Range(lo, hi int) Int { return Int{Min: lo, Max: hi} }

// Evidence of a finding: what was checked, against what, from where.
type Evidence struct {
	FieldPaths []string       `json:"field_paths"`
	Values     map[string]any `json:"values,omitempty"`
	Expected   string         `json:"expected"`
	ObservedAt time.Time      `json:"observed_at"`
	Source     string         `json:"source"`
	Confidence Confidence     `json:"confidence"`
	Details    map[string]any `json:"details,omitempty"`
}

// Finding is a FAIL evaluation enriched with priority, confidence and lifecycle.
type Finding struct {
	ID                    string     `json:"id,omitempty"`
	Fingerprint           string     `json:"fingerprint"`
	ResourceKey           string     `json:"resource_key"`
	ResourceType          string     `json:"resource_type"`
	ResourceName          string     `json:"resource_name"`
	PolicyID              string     `json:"policy_id"`
	PolicyVersion         int        `json:"policy_version"`
	Title                 string     `json:"title"`
	Severity              Severity   `json:"severity"`
	Priority              ScoreRange `json:"priority"`
	Confidence            Confidence `json:"confidence"`
	Lifecycle             Lifecycle  `json:"lifecycle"`
	ReasonCode            string     `json:"reason_code"`
	Evidence              Evidence   `json:"evidence"`
	RemediationTemplateID string     `json:"remediation_template_id,omitempty"`
	Recommendation        string     `json:"recommendation,omitempty"`
	FirstSeen             time.Time  `json:"first_seen"`
	LastSeen              time.Time  `json:"last_seen"`
}

// Relation is an edge of the graph with the state of its evidence.
type Relation struct {
	From        string        `json:"from_key"`
	To          string        `json:"to_key"`
	Kind        string        `json:"kind"`
	State       RelationState `json:"state"`
	EvidenceRef string        `json:"evidence_ref"`
	ObservedAt  time.Time     `json:"observed_at"`
}

// Fingerprint = hash(workspace, scope, resource_key, policy_id, major version) (SPEC §10).
func Fingerprint(workspace, scope, resourceKey, policyID string, majorVersion int) string {
	return HashBytes([]byte(strings.Join([]string{workspace, scope, resourceKey, policyID, fmt.Sprint(majorVersion)}, "\x1f")))
}

// HashBytes returns the hex sha256 of b.
func HashBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Tag keys used to declare intent on resources (documented in docs/tagging.md).
const (
	TagVisibility      = "cspm:visibility"     // private | public
	TagCriticality     = "cspm:criticality"    // critical | high | medium | low
	TagClassification  = "cspm:classification" // sensitive | internal | public
	TagRequireBoundary = "cspm:require-boundary"
)
