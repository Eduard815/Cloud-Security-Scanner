package contract

// Unit test on hand-written schemas (no server).

import (
	"strings"
	"testing"
)

func TestNullOnlyWhereNullable(t *testing.T) {
	s := &Spec{}
	schema := map[string]any{"type": "object", "required": []any{"items", "next"},
		"properties": map[string]any{
			"items": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"next":  map[string]any{"type": "string", "nullable": true},
		}}
	for _, c := range []struct {
		body map[string]any
		ok   bool
	}{
		{map[string]any{"items": []any{"a"}, "next": nil}, true},
		{map[string]any{"items": []any{}, "next": "c"}, true},
		{map[string]any{"items": nil, "next": nil}, false}, // a required array that is null
		{map[string]any{"next": nil}, false},               // missing
	} {
		err := s.check(schema, c.body, "$")
		if (err == nil) != c.ok {
			t.Errorf("%v: want ok=%v, got %v", c.body, c.ok, err)
		}
		if err != nil && len(c.body) == 2 && !strings.Contains(err.Error(), "null") {
			t.Errorf("error should name the null: %v", err)
		}
	}
}
