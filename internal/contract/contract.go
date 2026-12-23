// Package contract loads api/openapi.yaml and validates JSON responses against
// its schemas (the subset the spec uses: type, required, properties, items,
// enum, nullable, $ref). It backs the API contract tests. As in OpenAPI 3.0, a
// null value is valid only where the schema says nullable: true.
package contract

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Spec is a parsed OpenAPI document.
type Spec struct {
	doc map[string]any
}

// Load parses the OpenAPI file.
func Load(path string) (*Spec, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	return &Spec{doc: doc}, nil
}

// Operations returns "METHOD /path" for every documented operation.
func (s *Spec) Operations() []string {
	var out []string
	paths, _ := s.doc["paths"].(map[string]any)
	for p, v := range paths {
		ops, _ := v.(map[string]any)
		for m := range ops {
			out = append(out, strings.ToUpper(m)+" "+p)
		}
	}
	sort.Strings(out)
	return out
}

// Validate checks a JSON body returned by method+path with status.
func (s *Spec) Validate(method, path string, status int, body []byte) error {
	op, err := s.operation(method, path)
	if err != nil {
		return err
	}
	resps, _ := op["responses"].(map[string]any)
	resp, ok := resps[strconv.Itoa(status)]
	if !ok {
		return fmt.Errorf("%s %s: status %d not documented", method, path, status)
	}
	r, _ := s.resolve(resp).(map[string]any)
	content, _ := r["content"].(map[string]any)
	if content == nil {
		if len(strings.TrimSpace(string(body))) > 0 {
			return fmt.Errorf("%s %s %d: body not documented", method, path, status)
		}
		return nil
	}
	media, _ := content["application/json"].(map[string]any)
	if media == nil {
		return nil // non-JSON media type
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return fmt.Errorf("%s %s %d: invalid JSON: %w", method, path, status, err)
	}
	return s.check(media["schema"], v, "$")
}

// ValidateSchema checks a value against a named component schema.
func (s *Spec) ValidateSchema(name string, body []byte) error {
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		return err
	}
	return s.check(map[string]any{"$ref": "#/components/schemas/" + name}, v, "$")
}

func (s *Spec) operation(method, path string) (map[string]any, error) {
	paths, _ := s.doc["paths"].(map[string]any)
	p, ok := paths[path].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("path %s not documented", path)
	}
	op, ok := p[strings.ToLower(method)].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s %s not documented", method, path)
	}
	return op, nil
}

func (s *Spec) resolve(v any) any {
	for i := 0; i < 10; i++ {
		m, ok := v.(map[string]any)
		if !ok {
			return v
		}
		ref, ok := m["$ref"].(string)
		if !ok {
			return v
		}
		var cur any = s.doc
		for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
			cm, _ := cur.(map[string]any)
			cur = cm[part]
		}
		v = cur
	}
	return v
}

func (s *Spec) check(schema, v any, at string) error {
	sc, _ := s.resolve(schema).(map[string]any)
	if sc == nil {
		return nil
	}
	if v == nil {
		if nullable, _ := sc["nullable"].(bool); nullable || sc["type"] == nil {
			return nil
		}
		return fmt.Errorf("%s: null where %v is expected (not nullable)", at, sc["type"])
	}
	if enum, ok := sc["enum"].([]any); ok && v != nil {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("%s: %v not in enum %v", at, v, enum)
		}
	}
	switch sc["type"] {
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: expected object, got %T", at, v)
		}
		req, _ := sc["required"].([]any)
		for _, r := range req {
			if _, ok := m[fmt.Sprint(r)]; !ok {
				return fmt.Errorf("%s: missing required property %v", at, r)
			}
		}
		props, _ := sc["properties"].(map[string]any)
		for k, pv := range props {
			if x, ok := m[k]; ok {
				if err := s.check(pv, x, at+"."+k); err != nil {
					return err
				}
			}
		}
	case "array":
		l, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array, got %T", at, v)
		}
		for i, x := range l {
			if err := s.check(sc["items"], x, fmt.Sprintf("%s[%d]", at, i)); err != nil {
				return err
			}
		}
	case "string":
		if _, ok := v.(string); !ok {
			return fmt.Errorf("%s: expected string, got %T", at, v)
		}
	case "integer":
		f, ok := v.(float64)
		if !ok || f != float64(int64(f)) {
			return fmt.Errorf("%s: expected integer, got %v", at, v)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: expected boolean, got %T", at, v)
		}
	}
	return nil
}
