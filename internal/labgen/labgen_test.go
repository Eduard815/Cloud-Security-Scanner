package labgen

import (
	"encoding/json"
	"testing"

	"cloud-security-scanner/internal/normalize"
)

func TestDeterministicAndValid(t *testing.T) {
	a, _ := json.Marshal(Generate(500, 7))
	b, _ := json.Marshal(Generate(500, 7))
	if string(a) != string(b) {
		t.Fatal("same seed must give the same collection")
	}
	c, _ := json.Marshal(Generate(500, 8))
	if string(a) == string(c) {
		t.Fatal("different seeds should differ")
	}
	fx := Generate(500, 7)
	if len(fx.Records) < 450 || len(fx.Records) > 550 {
		t.Fatalf("size %d not close to 500", len(fx.Records))
	}
	n := normalize.New()
	for _, r := range fx.Records {
		if _, _, err := n.Normalize(r); err != nil {
			t.Fatalf("%s %s: %v", r.Type, r.NativeID, err)
		}
	}
}
