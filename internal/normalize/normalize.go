// Package normalize turns RawRecords into canonical Resources. It is strict per
// type: only allow-listed fields survive, every field gets a FieldState, and a
// value with the wrong shape becomes ERROR rather than being guessed.
package normalize

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// ErrUnsupportedType is returned for types without a schema.
var ErrUnsupportedType = errors.New("unsupported resource type")

// Limits bound what the normalizer accepts from one record.
const (
	maxStringLen  = 2048
	maxListLen    = 1000
	maxObjectSize = 256 * 1024
)

// Providers that may emit records. Kubernetes (E1) and Azure (E2) use the same
// strict per-type allowlists as AWS and Terraform (ADR-0010).
var Providers = map[string]bool{"aws": true, "terraform": true, "kubernetes": true, "azure": true}

// Normalizer is stateless and safe for concurrent use.
type Normalizer struct{}

// New returns a Normalizer.
func New() *Normalizer { return &Normalizer{} }

// Normalize validates raw against its type schema (SPEC §4 contract).
func (n *Normalizer) Normalize(raw domain.RawRecord) (domain.Resource, map[string]domain.FieldState, error) {
	schema, ok := Schemas[raw.Type]
	if !ok {
		return domain.Resource{}, nil, fmt.Errorf("%w: %s", ErrUnsupportedType, raw.Type)
	}
	if !Providers[raw.Provider] {
		return domain.Resource{}, nil, fmt.Errorf("invalid provider %q", raw.Provider)
	}
	if strings.TrimSpace(raw.NativeID) == "" || strings.TrimSpace(raw.ScopeID) == "" {
		return domain.Resource{}, nil, errors.New("record without native id or scope")
	}
	region := raw.Region
	if schema.Global {
		region = "global"
	}
	key := raw.Key
	if key == "" {
		key = domain.ResourceKey(raw.Provider, raw.ScopeID, region, raw.Type, raw.NativeID)
	}
	attrs := map[string]any{}
	states := map[string]domain.FieldState{}
	for _, fld := range schema.Fields {
		state, val := n.field(raw, fld)
		states[fld.Path] = state
		if state == domain.FieldKnown {
			setPath(attrs, fld.Path, val)
		}
	}
	res := domain.Resource{
		Key:         key,
		Provider:    raw.Provider,
		ScopeID:     raw.ScopeID,
		Region:      region,
		Type:        raw.Type,
		NativeID:    redact.Name(raw.NativeID),
		Name:        redact.Name(firstNonEmpty(raw.Name, raw.NativeID)),
		Attributes:  attrs,
		FieldStates: states,
		Terraform:   raw.Terraform,
		Provenance: domain.Provenance{
			Collector: raw.Collector, Operation: raw.Operation,
			ObservedAt: raw.ObservedAt.UTC(), SchemaVersion: domain.SchemaVersion,
		},
	}
	if tg, ok := attrs["tags"].(map[string]string); ok {
		res.Tags = tg
	}
	for _, d := range raw.Derived {
		if states[d] == domain.FieldKnown {
			res.Derived = append(res.Derived, d)
		}
	}
	sort.Strings(res.Derived)
	res.Hash = res.ComputeHash()
	return res, states, nil
}

func (n *Normalizer) field(raw domain.RawRecord, fld Field) (domain.FieldState, any) {
	if _, bad := raw.FieldErrors[fld.Path]; bad || hintMatches(keys(raw.FieldErrors), fld.Path) {
		return domain.FieldError, nil
	}
	if hintMatches(raw.Redacted, fld.Path) {
		return domain.FieldRedacted, nil
	}
	if hintMatches(raw.Unknown, fld.Path) {
		return domain.FieldUnknown, nil
	}
	if hintMatches(raw.NotApplic, fld.Path) {
		return domain.FieldNotApplicable, nil
	}
	v, ok := getPath(raw.Data, fld.Path)
	if !ok || v == nil {
		return domain.FieldUnknown, nil // absent never means false
	}
	cv, err := coerce(v, fld)
	if err != nil {
		return domain.FieldError, nil
	}
	return domain.FieldKnown, cv
}

func coerce(v any, fld Field) (any, error) {
	switch fld.Kind {
	case KindBool:
		b, ok := v.(bool)
		if !ok {
			return nil, errors.New("not a bool")
		}
		return b, nil
	case KindString:
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("not a string")
		}
		if len(fld.Enum) > 0 && !contains(fld.Enum, s) {
			return nil, fmt.Errorf("value outside enum")
		}
		return redact.Truncate(redact.String(s), maxStringLen), nil
	case KindInt:
		switch t := v.(type) {
		case int:
			return t, nil
		case int32:
			return int(t), nil
		case int64:
			return int(t), nil
		case float64:
			if t != math.Trunc(t) || math.IsInf(t, 0) {
				return nil, errors.New("not an integer")
			}
			return int(t), nil
		case json.Number:
			i, err := t.Int64()
			return int(i), err
		}
		return nil, errors.New("not an int")
	case KindStringList:
		list, err := toList(v)
		if err != nil {
			return nil, err
		}
		out := make([]string, 0, len(list))
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return nil, errors.New("list item not a string")
			}
			out = append(out, redact.Truncate(redact.String(s), maxStringLen))
		}
		sort.Strings(out)
		return out, nil
	case KindStringMap:
		m := map[string]string{}
		switch t := v.(type) {
		case map[string]string:
			for k, x := range t {
				m[redact.Truncate(k, 128)] = redact.Truncate(redact.String(x), 256)
			}
		case map[string]any:
			for k, x := range t {
				s, ok := x.(string)
				if !ok {
					return nil, errors.New("map value not a string")
				}
				m[redact.Truncate(k, 128)] = redact.Truncate(redact.String(s), 256)
			}
		default:
			return nil, errors.New("not a map")
		}
		if len(m) > maxListLen {
			return nil, errors.New("map too large")
		}
		return m, nil
	case KindObject:
		obj, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("not an object")
		}
		if err := sizeOK(obj); err != nil {
			return nil, err
		}
		return redact.Value(obj), nil
	case KindObjectList:
		list, err := toList(v)
		if err != nil {
			return nil, err
		}
		out := make([]any, 0, len(list))
		for _, x := range list {
			o, ok := x.(map[string]any)
			if !ok {
				return nil, errors.New("list item not an object")
			}
			out = append(out, redact.Value(o))
		}
		if err := sizeOK(out); err != nil {
			return nil, err
		}
		return out, nil
	}
	return nil, errors.New("unknown kind")
}

func toList(v any) ([]any, error) {
	switch t := v.(type) {
	case []any:
		if len(t) > maxListLen {
			return nil, errors.New("list too long")
		}
		return t, nil
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return toList(out)
	case []map[string]any:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return toList(out)
	}
	return nil, errors.New("not a list")
}

func sizeOK(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxObjectSize {
		return errors.New("object too large")
	}
	return nil
}

// hintMatches reports whether a hint path covers field path p: equal, a parent
// of p, or a child of p (a partially unknown object makes the whole field unknown).
func hintMatches(hints []string, p string) bool {
	for _, h := range hints {
		if h == p || strings.HasPrefix(p, h+".") || strings.HasPrefix(h, p+".") {
			return true
		}
	}
	return false
}

func getPath(m map[string]any, path string) (any, bool) {
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[part]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func setPath(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = v
}

// GetPath reads a dotted path from nested attributes.
func GetPath(m map[string]any, path string) (any, bool) { return getPath(m, path) }

// SetPath writes a dotted path into nested attributes, creating parents.
func SetPath(m map[string]any, path string, v any) { setPath(m, path, v) }

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
