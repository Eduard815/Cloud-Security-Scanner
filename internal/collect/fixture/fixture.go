// Package fixture loads offline inputs: a Terraform plan JSON, a recorded,
// sanitized AWS collection (the same RawRecords the live collector emits), or a
// recorded Azure Resource Graph response (mapped by the live collector's mapper).
package fixture

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	azcol "cloud-security-scanner/internal/collect/azure"
	tf "cloud-security-scanner/internal/collect/terraform"
	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// AWSFixture is a recorded collection. It contains only allow-listed fields.
type AWSFixture struct {
	SchemaVersion string             `json:"schema_version"`
	Kind          string             `json:"kind"` // "aws-collection"
	Label         string             `json:"label"`
	AccountID     string             `json:"account_id"`
	Regions       []string           `json:"regions"`
	RecordedAt    time.Time          `json:"recorded_at"`
	Records       []domain.RawRecord `json:"records"`
	Coverage      domain.Coverage    `json:"coverage"`
}

// AzureFixture is a recorded set of Resource Graph query results for one subscription.
type AzureFixture struct {
	SchemaVersion  string        `json:"schema_version"`
	Kind           string        `json:"kind"` // "azure-resource-graph"
	Label          string        `json:"label"`
	SubscriptionID string        `json:"subscription_id"`
	RecordedAt     time.Time     `json:"recorded_at"`
	Results        azcol.Results `json:"results"`
}

// Loaded is a ready-to-scan input.
type Loaded struct {
	Provider   string
	Scope      string
	Label      string
	Records    []domain.RawRecord
	Coverage   domain.Coverage
	ObservedAt time.Time
	Terraform  *tf.Result
	InputHash  string
}

// ErrUnknownFormat is returned when the file is neither a plan nor a recorded collection.
var ErrUnknownFormat = redact.NewSafe("FIXTURE_UNKNOWN_FORMAT", "file is neither a terraform plan JSON, an aws-collection nor an azure-resource-graph fixture", false, nil)

// LoadFile loads a fixture from disk.
func LoadFile(path, workspace string, at time.Time) (*Loaded, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open fixture: %w", err)
	}
	defer func() { _ = f.Close() }()
	return Load(f, workspace, at)
}

// Load detects the format and loads it. at is used for plans (which carry no timestamp).
func Load(r io.Reader, workspace string, at time.Time) (*Loaded, error) {
	data, err := io.ReadAll(io.LimitReader(r, tf.DefaultLimits.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > tf.DefaultLimits.MaxBytes {
		return nil, tf.ErrTooLarge
	}
	var probe struct {
		FormatVersion *string         `json:"format_version"`
		Kind          string          `json:"kind"`
		PlannedValues json.RawMessage `json:"planned_values"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, tf.ErrInvalidJSON
	}
	hash := domain.HashBytes(data)
	switch {
	case probe.FormatVersion != nil:
		plan, err := tf.Decode(bytes.NewReader(data), tf.DefaultLimits)
		if err != nil {
			return nil, err
		}
		if workspace == "" {
			workspace = "local/default"
		}
		res := tf.Map(plan, workspace, at)
		return &Loaded{Provider: "terraform", Scope: workspace, Label: "terraform plan", Records: res.Records,
			Coverage: res.Coverage, ObservedAt: at.UTC(), Terraform: res, InputHash: hash}, nil
	case probe.Kind == "aws-collection":
		var fx AWSFixture
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&fx); err != nil {
			return nil, redact.NewSafe("FIXTURE_INVALID", "aws-collection fixture does not match the schema", false, err)
		}
		if fx.SchemaVersion != "1" || fx.AccountID == "" {
			return nil, errors.New("aws-collection fixture needs schema_version 1 and account_id")
		}
		for i := range fx.Records {
			rec := &fx.Records[i]
			if rec.Provider == "" {
				rec.Provider = "aws"
			}
			if rec.ScopeID == "" {
				rec.ScopeID = fx.AccountID
			}
			if rec.ScopeID != fx.AccountID {
				return nil, redact.NewSafe("FIXTURE_FOREIGN_ACCOUNT", "record outside the fixture account", false, nil)
			}
			if rec.ObservedAt.IsZero() {
				rec.ObservedAt = fx.RecordedAt
			}
			if rec.Collector == "" {
				rec.Collector = "fixture"
			}
		}
		return &Loaded{Provider: "aws", Scope: fx.AccountID, Label: fx.Label, Records: fx.Records,
			Coverage: fx.Coverage, ObservedAt: fx.RecordedAt.UTC(), InputHash: hash}, nil
	case probe.Kind == "azure-resource-graph":
		var fx AzureFixture
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&fx); err != nil {
			return nil, redact.NewSafe("FIXTURE_INVALID", "azure-resource-graph fixture does not match the schema", false, err)
		}
		if fx.SchemaVersion != "1" || (azcol.Scope{Subscriptions: []string{fx.SubscriptionID}}).Validate() != nil {
			return nil, errors.New("azure-resource-graph fixture needs schema_version 1 and a subscription_id GUID")
		}
		recs, cov, err := azcol.Mapper{Collector: "fixture", ObservedAt: fx.RecordedAt}.Map(fx.Results)
		if err != nil {
			return nil, redact.NewSafe("FIXTURE_INVALID", "azure-resource-graph fixture has an invalid row", false, err)
		}
		sub := strings.ToLower(fx.SubscriptionID)
		for _, r := range recs {
			if r.ScopeID != sub {
				return nil, redact.NewSafe("FIXTURE_FOREIGN_SUBSCRIPTION", "row outside the fixture subscription", false, nil)
			}
		}
		return &Loaded{Provider: "azure", Scope: sub, Label: fx.Label, Records: recs,
			Coverage: cov, ObservedAt: fx.RecordedAt.UTC(), InputHash: hash}, nil
	}
	return nil, ErrUnknownFormat
}
