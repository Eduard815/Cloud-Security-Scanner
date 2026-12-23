// Package terraform imports `terraform show -json` plan output. It never runs
// Terraform, plugins or code from the file: it decodes JSON with size, depth
// and count limits, drops sensitive values before anything is persisted, and
// maps supported resource types to canonical RawRecords.
package terraform

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"cloud-security-scanner/internal/redact"
)

// Limits for hostile input (SPEC §7, §14).
type Limits struct {
	MaxBytes     int64
	MaxDepth     int
	MaxResources int
	MaxModules   int
}

// DefaultLimits follow the SPEC: 25 MiB, bounded depth and resource count.
var DefaultLimits = Limits{MaxBytes: 25 << 20, MaxDepth: 64, MaxResources: 20000, MaxModules: 500}

// Import errors are safe to return to API clients.
var (
	ErrTooLarge           = redact.NewSafe("PLAN_TOO_LARGE", "plan exceeds the size limit", false, nil)
	ErrTooDeep            = redact.NewSafe("PLAN_TOO_DEEP", "plan JSON nesting exceeds the depth limit", false, nil)
	ErrTooManyResources   = redact.NewSafe("PLAN_TOO_MANY_RESOURCES", "plan exceeds the resource limit", false, nil)
	ErrInvalidJSON        = redact.NewSafe("PLAN_INVALID_JSON", "plan is not valid JSON", false, nil)
	ErrUnsupportedVersion = redact.NewSafe("PLAN_UNSUPPORTED_FORMAT", "plan format_version major is not supported", false, nil)
	ErrNotAPlan           = redact.NewSafe("PLAN_NOT_A_PLAN", "document is not a terraform plan (planned_values missing)", false, nil)
)

// Plan is the subset of the plan JSON format the importer reads. Unknown
// compatible fields are ignored.
type Plan struct {
	FormatVersion    string           `json:"format_version"`
	TerraformVersion string           `json:"terraform_version"`
	PlannedValues    *plannedValues   `json:"planned_values"`
	ResourceChanges  []resourceChange `json:"resource_changes"`
	Configuration    *configuration   `json:"configuration"`
}

type plannedValues struct {
	RootModule module `json:"root_module"`
}

type module struct {
	Address      string            `json:"address"`
	Resources    []plannedResource `json:"resources"`
	ChildModules []module          `json:"child_modules"`
}

type plannedResource struct {
	Address         string          `json:"address"`
	Mode            string          `json:"mode"`
	Type            string          `json:"type"`
	Name            string          `json:"name"`
	Index           json.RawMessage `json:"index"`
	ProviderName    string          `json:"provider_name"`
	Values          map[string]any  `json:"values"`
	SensitiveValues any             `json:"sensitive_values"`
}

type resourceChange struct {
	Address       string `json:"address"`
	ModuleAddress string `json:"module_address"`
	Mode          string `json:"mode"`
	Type          string `json:"type"`
	Name          string `json:"name"`
	ProviderName  string `json:"provider_name"`
	Change        struct {
		Actions        []string `json:"actions"`
		AfterUnknown   any      `json:"after_unknown"`
		AfterSensitive any      `json:"after_sensitive"`
	} `json:"change"`
}

type configuration struct {
	ProviderConfig map[string]providerConfig `json:"provider_config"`
	RootModule     configModule              `json:"root_module"`
}

type providerConfig struct {
	Name        string                `json:"name"`
	FullName    string                `json:"full_name"`
	Alias       string                `json:"alias"`
	ModuleAddr  string                `json:"module_address"`
	Expressions map[string]expression `json:"expressions"`
}

type configModule struct {
	Resources   []configResource      `json:"resources"`
	ModuleCalls map[string]moduleCall `json:"module_calls"`
}

type moduleCall struct {
	Source string       `json:"source"`
	Module configModule `json:"module"`
}

type configResource struct {
	Address           string                     `json:"address"`
	Mode              string                     `json:"mode"`
	Type              string                     `json:"type"`
	Name              string                     `json:"name"`
	ProviderConfigKey string                     `json:"provider_config_key"`
	Expressions       map[string]json.RawMessage `json:"expressions"`
}

type expression struct {
	ConstantValue any      `json:"constant_value"`
	References    []string `json:"references"`
}

// Decode reads a plan with limits. The body is never logged.
func Decode(r io.Reader, lim Limits) (*Plan, error) {
	if lim.MaxBytes <= 0 {
		lim = DefaultLimits
	}
	data, err := io.ReadAll(io.LimitReader(r, lim.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read plan: %w", err)
	}
	if int64(len(data)) > lim.MaxBytes {
		return nil, ErrTooLarge
	}
	if err := checkDepth(data, lim.MaxDepth); err != nil {
		return nil, err
	}
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&p); err != nil {
		return nil, ErrInvalidJSON
	}
	if dec.More() {
		return nil, ErrInvalidJSON
	}
	if err := checkFormat(p.FormatVersion); err != nil {
		return nil, err
	}
	if p.PlannedValues == nil {
		return nil, ErrNotAPlan
	}
	count, modules := 0, 0
	var walk func(m *module, depth int) error
	walk = func(m *module, depth int) error {
		modules++
		if modules > lim.MaxModules || depth > lim.MaxDepth {
			return ErrTooDeep
		}
		count += len(m.Resources)
		if count > lim.MaxResources {
			return ErrTooManyResources
		}
		for i := range m.ChildModules {
			if err := walk(&m.ChildModules[i], depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(&p.PlannedValues.RootModule, 0); err != nil {
		return nil, err
	}
	if len(p.ResourceChanges) > lim.MaxResources*2 {
		return nil, ErrTooManyResources
	}
	return &p, nil
}

// checkDepth streams tokens to reject deeply nested documents before full decode.
func checkDepth(data []byte, max int) error {
	dec := json.NewDecoder(bufio.NewReader(bytes.NewReader(data)))
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrInvalidJSON
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth > max {
					return ErrTooDeep
				}
			default:
				depth--
			}
		}
	}
}

// checkFormat accepts format_version 1.x (compatible additions allowed).
func checkFormat(v string) error {
	major, _, ok := strings.Cut(v, ".")
	if !ok {
		major = v
	}
	n, err := strconv.Atoi(major)
	if err != nil || n != 1 {
		return ErrUnsupportedVersion
	}
	return nil
}

// Instance is a planned managed resource with its change metadata.
type Instance struct {
	Address      string
	ModuleAddr   string
	ConfigAddr   string // address without instance keys, used to match configuration
	Type         string
	Name         string
	ProviderName string
	ProviderKey  string
	Values       map[string]any
	Unknown      any // after_unknown tree
	Sensitive    any // union of sensitive_values and after_sensitive
	Actions      []string
	References   map[string][]string // expression name -> references (from configuration)
	Configured   map[string]bool     // expression names present in configuration
}

// Replace reports a replacement (delete+create in any order).
func (i *Instance) Replace() bool {
	return len(i.Actions) == 2 && contains(i.Actions, "delete") && contains(i.Actions, "create")
}

// Summary describes what the import saw, without values.
type Summary struct {
	FormatVersion    string         `json:"format_version"`
	TerraformVersion string         `json:"terraform_version"`
	Managed          int            `json:"managed_resources"`
	DataSources      int            `json:"data_sources"`
	DeleteOnly       []string       `json:"delete_only"`
	Replaced         []string       `json:"replaced"`
	ActionCounts     map[string]int `json:"action_counts"`
}

// Instances flattens planned managed resources (root and child modules) and
// correlates them with resource_changes and configuration by address.
func (p *Plan) Instances() ([]*Instance, Summary) {
	sum := Summary{FormatVersion: p.FormatVersion, TerraformVersion: p.TerraformVersion, ActionCounts: map[string]int{}}
	changes := map[string]*resourceChange{}
	for i := range p.ResourceChanges {
		rc := &p.ResourceChanges[i]
		changes[rc.Address] = rc
		if rc.Mode == "managed" {
			act := strings.Join(rc.Change.Actions, "+")
			sum.ActionCounts[act]++
			if len(rc.Change.Actions) == 1 && rc.Change.Actions[0] == "delete" {
				sum.DeleteOnly = append(sum.DeleteOnly, rc.Address)
			}
		}
	}
	cfg := map[string]configResource{}
	if p.Configuration != nil {
		collectConfig(p.Configuration.RootModule, "", cfg, 0)
	}
	var out []*Instance
	var walk func(m *module)
	walk = func(m *module) {
		for i := range m.Resources {
			r := &m.Resources[i]
			if r.Mode != "managed" {
				sum.DataSources++
				continue
			}
			inst := &Instance{
				Address: r.Address, ModuleAddr: m.Address, Type: r.Type, Name: r.Name,
				ProviderName: r.ProviderName, Values: r.Values, Sensitive: r.SensitiveValues,
			}
			inst.ConfigAddr = configAddress(m.Address, r.Type, r.Name)
			if rc, ok := changes[r.Address]; ok {
				inst.Actions = rc.Change.Actions
				inst.Unknown = rc.Change.AfterUnknown
				inst.Sensitive = mergeSensitive(inst.Sensitive, rc.Change.AfterSensitive)
			} else {
				inst.Actions = []string{"no-op"}
			}
			if c, ok := cfg[inst.ConfigAddr]; ok {
				inst.ProviderKey = c.ProviderConfigKey
				inst.References = references(c.Expressions)
				inst.Configured = map[string]bool{}
				for k := range c.Expressions {
					inst.Configured[k] = true
				}
			}
			if inst.Replace() {
				sum.Replaced = append(sum.Replaced, inst.Address)
			}
			out = append(out, inst)
			sum.Managed++
		}
		for i := range m.ChildModules {
			walk(&m.ChildModules[i])
		}
	}
	walk(&p.PlannedValues.RootModule)
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	sort.Strings(sum.DeleteOnly)
	sort.Strings(sum.Replaced)
	return out, sum
}

// Region returns the constant region of the provider configuration, or "".
func (p *Plan) Region(providerKey string) string {
	if p.Configuration == nil {
		return ""
	}
	pc, ok := p.Configuration.ProviderConfig[providerKey]
	if !ok {
		pc, ok = p.Configuration.ProviderConfig["aws"]
	}
	if !ok {
		return ""
	}
	if e, ok := pc.Expressions["region"]; ok {
		if s, ok := e.ConstantValue.(string); ok {
			return s
		}
	}
	return ""
}

func collectConfig(m configModule, prefix string, out map[string]configResource, depth int) {
	if depth > 64 {
		return
	}
	for _, r := range m.Resources {
		if r.Mode != "managed" {
			continue
		}
		addr := r.Address
		if prefix != "" {
			addr = prefix + "." + r.Address
		}
		out[addr] = r
	}
	names := make([]string, 0, len(m.ModuleCalls))
	for n := range m.ModuleCalls {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		p := "module." + n
		if prefix != "" {
			p = prefix + "." + p
		}
		collectConfig(m.ModuleCalls[n].Module, p, out, depth+1)
	}
}

// configAddress strips instance keys: module.a["x"].module.b[0] -> module.a.module.b.
func configAddress(moduleAddr, typ, name string) string {
	base := typ + "." + name
	if moduleAddr == "" {
		return base
	}
	return stripIndexes(moduleAddr) + "." + base
}

func stripIndexes(s string) string {
	var b strings.Builder
	depth := 0
	inStr := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
		case c == '[':
			depth++
		case c == ']':
			depth--
		case c == '"' && depth > 0:
			inStr = true
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// references extracts top-level and nested block references from configuration expressions.
func references(exprs map[string]json.RawMessage) map[string][]string {
	out := map[string][]string{}
	for name, raw := range exprs {
		var e expression
		if json.Unmarshal(raw, &e) == nil && len(e.References) > 0 {
			out[name] = e.References
			continue
		}
		// nested blocks are arrays of objects of expressions
		var blocks []map[string]json.RawMessage
		if json.Unmarshal(raw, &blocks) == nil {
			for _, b := range blocks {
				for k, v := range references(b) {
					out[name+"."+k] = append(out[name+"."+k], v...)
				}
			}
		}
	}
	return out
}

func mergeSensitive(a, b any) any {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	if ab, ok := a.(bool); ok && ab {
		return true
	}
	if bb, ok := b.(bool); ok && bb {
		return true
	}
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		out := map[string]any{}
		for k, v := range am {
			out[k] = v
		}
		for k, v := range bm {
			out[k] = mergeSensitive(out[k], v)
		}
		return out
	}
	al, aok := a.([]any)
	bl, bok := b.([]any)
	if aok && bok {
		n := len(al)
		if len(bl) > n {
			n = len(bl)
		}
		out := make([]any, n)
		for i := 0; i < n; i++ {
			var x, y any
			if i < len(al) {
				x = al[i]
			}
			if i < len(bl) {
				y = bl[i]
			}
			out[i] = mergeSensitive(x, y)
		}
		return out
	}
	if aok || bok {
		if aok {
			return a
		}
		return b
	}
	return a
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
