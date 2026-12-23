package normalize

import (
	"errors"
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
)

func rec(typ string, data map[string]any) domain.RawRecord {
	return domain.RawRecord{Provider: "aws", ScopeID: "111122223333", Region: "eu-central-1", Type: typ, NativeID: "x", Data: data, ObservedAt: time.Unix(0, 0)}
}

func TestAbsentIsUnknownNotFalse(t *testing.T) {
	r, st, err := New().Normalize(rec("aws.s3.bucket", map[string]any{"name": "b"}))
	if err != nil {
		t.Fatal(err)
	}
	if st["public_access_block.block_public_acls"] != domain.FieldUnknown {
		t.Fatalf("absent flag must be UNKNOWN, got %s", st["public_access_block.block_public_acls"])
	}
	if _, ok := GetPath(r.Attributes, "public_access_block.block_public_acls"); ok {
		t.Fatal("unknown value must not be present in attributes")
	}
}

func TestStrictTypesAndAllowlist(t *testing.T) {
	r, st, err := New().Normalize(rec("aws.ec2.instance", map[string]any{
		"network":          map[string]any{"public_ip": "yes"},
		"metadata_options": map[string]any{"http_tokens": "sometimes"},
		"user_data":        "secret stuff",
		"tags":             map[string]any{"owner": "a"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if st["network.public_ip"] != domain.FieldError {
		t.Errorf("wrong type must be ERROR, got %s", st["network.public_ip"])
	}
	if st["metadata_options.http_tokens"] != domain.FieldError {
		t.Errorf("value outside enum must be ERROR, got %s", st["metadata_options.http_tokens"])
	}
	if _, ok := r.Attributes["user_data"]; ok {
		t.Error("non-allow-listed attribute must be dropped")
	}
	if r.Tags["owner"] != "a" || st["tags"] != domain.FieldKnown {
		t.Error("tags must be kept")
	}
}

func TestHintsTakePrecedence(t *testing.T) {
	raw := rec("aws.s3.bucket", map[string]any{"public_access_block": map[string]any{"block_public_acls": true, "ignore_public_acls": true}})
	raw.Redacted = []string{"public_access_block.block_public_acls"}
	raw.Unknown = []string{"public_access_block"}
	raw.FieldErrors = map[string]string{"versioning.status": "AccessDenied"}
	_, st, _ := New().Normalize(raw)
	if st["public_access_block.block_public_acls"] != domain.FieldRedacted {
		t.Errorf("redacted: %s", st["public_access_block.block_public_acls"])
	}
	if st["public_access_block.ignore_public_acls"] != domain.FieldUnknown {
		t.Errorf("parent unknown hint: %s", st["public_access_block.ignore_public_acls"])
	}
	if st["versioning.status"] != domain.FieldError {
		t.Errorf("field error: %s", st["versioning.status"])
	}
}

func TestUnsupportedAndInvalid(t *testing.T) {
	if _, _, err := New().Normalize(rec("aws.athena.workgroup", nil)); !errors.Is(err, ErrUnsupportedType) {
		t.Errorf("want unsupported, got %v", err)
	}
	r := rec("aws.s3.bucket", nil)
	r.NativeID = ""
	if _, _, err := New().Normalize(r); err == nil {
		t.Error("record without native id must be rejected")
	}
}

func TestKeyAndGlobalRegion(t *testing.T) {
	r, _, _ := New().Normalize(rec("aws.iam.role", map[string]any{"role_name": "x"}))
	if r.Region != "global" || r.Key != "aws:111122223333:global:aws.iam.role:x" {
		t.Errorf("iam must be global, key=%s", r.Key)
	}
	if r.Hash == "" || r.Provenance.SchemaVersion != domain.SchemaVersion {
		t.Error("hash and provenance required")
	}
}

func TestSecretsInStringsAreMasked(t *testing.T) {
	r, _, _ := New().Normalize(rec("aws.s3.bucket", map[string]any{"tags": map[string]any{"note": "key AKIAABCDEFGHIJKLMNOP"}}))
	if r.Tags["note"] == "key AKIAABCDEFGHIJKLMNOP" {
		t.Error("access key in tag value must be masked")
	}
}
