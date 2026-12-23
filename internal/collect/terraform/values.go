package terraform

import (
	"strconv"
	"strings"
)

// valState says what the plan knows about a native attribute path.
type valState int

const (
	stKnown valState = iota
	stAbsent
	stUnknown
	stSensitive
)

// get reads a native path ("metadata_options.0.http_tokens") from an instance,
// honouring sensitive and unknown markers. Sensitive wins over unknown.
func (i *Instance) get(path string) (any, valState) {
	parts := strings.Split(path, ".")
	if marked(i.Sensitive, parts) {
		return nil, stSensitive
	}
	if marked(i.Unknown, parts) {
		return nil, stUnknown
	}
	var cur any = i.Values
	for _, p := range parts {
		switch t := cur.(type) {
		case map[string]any:
			v, ok := t[p]
			if !ok {
				return nil, stAbsent
			}
			cur = v
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(t) {
				return nil, stAbsent
			}
			cur = t[idx]
		default:
			return nil, stAbsent
		}
	}
	if cur == nil {
		return nil, stAbsent
	}
	return cur, stKnown
}

// subtreeMarked reports whether any leaf under path is marked (unknown or sensitive).
func subtreeMarked(tree any, path string) bool {
	parts := strings.Split(path, ".")
	if marked(tree, parts) {
		return true
	}
	cur := tree
	for _, p := range parts {
		switch t := cur.(type) {
		case map[string]any:
			cur = t[p]
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(t) {
				return false
			}
			cur = t[idx]
		default:
			return false
		}
	}
	return anyTrue(cur)
}

func anyTrue(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case map[string]any:
		for _, x := range t {
			if anyTrue(x) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if anyTrue(x) {
				return true
			}
		}
	}
	return false
}

// marked walks a marker tree (after_unknown / after_sensitive); true at any prefix marks the path.
func marked(tree any, parts []string) bool {
	cur := tree
	for _, p := range parts {
		if b, ok := cur.(bool); ok {
			return b
		}
		switch t := cur.(type) {
		case map[string]any:
			cur = t[p]
		case []any:
			idx, err := strconv.Atoi(p)
			if err != nil || idx < 0 || idx >= len(t) {
				return false
			}
			cur = t[idx]
		default:
			return false
		}
	}
	b, ok := cur.(bool)
	return ok && b
}

func (i *Instance) str(path string) (string, valState) {
	v, st := i.get(path)
	if st != stKnown {
		return "", st
	}
	s, ok := v.(string)
	if !ok {
		return "", stAbsent
	}
	return s, stKnown
}

func (i *Instance) configured(attr string) bool { return i.Configured[attr] }
