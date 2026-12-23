package terraform

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

// Result of an import: canonical raw records, coverage and a value-free summary.
type Result struct {
	Workspace string             `json:"workspace"`
	Records   []domain.RawRecord `json:"records"`
	Coverage  domain.Coverage    `json:"coverage"`
	Summary   Summary            `json:"summary"`
	Notes     []string           `json:"notes,omitempty"`
}

// Map converts a decoded plan into canonical records. workspace identifies the
// repository and Terraform workspace ("repo/workspace"); observedAt is the import time.
func Map(p *Plan, workspace string, observedAt time.Time) *Result {
	insts, sum := p.Instances()
	m := &mapper{plan: p, ws: workspace, at: observedAt.UTC(), byAddr: map[string]*Instance{}, records: map[string]*domain.RawRecord{}}
	for _, in := range insts {
		m.byAddr[in.Address] = in
	}
	res := &Result{Workspace: workspace, Summary: sum}
	unsupported := map[string]int{}
	// Parents first, children merge into them afterwards.
	for _, in := range insts {
		if in.isDeleteOnly() {
			continue
		}
		switch in.Type {
		case "aws_s3_bucket":
			m.bucket(in)
		case "aws_s3_account_public_access_block":
			m.accountPAB(in)
		case "aws_instance":
			m.instance(in)
		case "aws_ebs_volume":
			m.volume(in)
		case "aws_security_group":
			m.securityGroup(in)
		case "aws_subnet":
			m.subnet(in)
		case "aws_vpc":
			m.vpc(in)
		case "aws_iam_role":
			m.role(in)
		case "aws_iam_policy":
			m.policy(in)
		case "aws_iam_instance_profile":
			m.instanceProfile(in)
		case "aws_db_instance":
			m.dbInstance(in)
		case "aws_cloudtrail":
			m.trail(in)
		case "aws_s3_bucket_public_access_block", "aws_s3_bucket_versioning",
			"aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_ownership_controls",
			"aws_s3_bucket_policy", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule",
			"aws_vpc_security_group_egress_rule", "aws_iam_role_policy", "aws_iam_role_policy_attachment":
			// merged below
		default:
			if !m.parentMore(in) && !childTypes[in.Type] {
				unsupported[in.Type]++
			}
		}
	}
	for _, in := range insts {
		if in.isDeleteOnly() {
			continue
		}
		switch in.Type {
		case "aws_s3_bucket_public_access_block":
			m.mergeBucketPAB(in)
		case "aws_s3_bucket_versioning":
			m.mergeBucketVersioning(in)
		case "aws_s3_bucket_server_side_encryption_configuration":
			m.mergeBucketSSE(in)
		case "aws_s3_bucket_ownership_controls":
			m.mergeBucketOwnership(in)
		case "aws_s3_bucket_policy":
			m.mergeBucketPolicy(in)
		case "aws_security_group_rule":
			m.mergeSGRule(in)
		case "aws_vpc_security_group_ingress_rule":
			m.mergeVPCSGRule(in, "ingress")
		case "aws_vpc_security_group_egress_rule":
			m.mergeVPCSGRule(in, "egress")
		case "aws_iam_role_policy":
			m.mergeRolePolicy(in)
		case "aws_iam_role_policy_attachment":
			m.mergeRoleAttachment(in)
		default:
			if childTypes[in.Type] {
				m.childMore(in)
			}
		}
	}
	m.finalizeBuckets()
	m.finalizeKnownCIDRs()
	keys := make([]string, 0, len(m.records))
	for k := range m.records {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	counts := map[string]int{}
	for _, k := range keys {
		r := m.records[k]
		res.Records = append(res.Records, *r)
		counts[r.Type]++
	}
	region := p.Region("aws")
	if region == "" {
		region = "unknown"
	}
	types := make([]string, 0, len(counts))
	for t := range counts {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		res.Coverage = append(res.Coverage, domain.CoverageEntry{Collector: "terraform:" + t, Region: region, Status: domain.CoverageComplete, Pages: 1, Count: counts[t]})
	}
	ut := make([]string, 0, len(unsupported))
	for t := range unsupported {
		ut = append(ut, t)
	}
	sort.Strings(ut)
	for _, t := range ut {
		res.Coverage = append(res.Coverage, domain.CoverageEntry{Collector: "terraform:" + t, Region: region, Status: domain.CoverageUnsupported, Count: unsupported[t], Detail: "resource type not supported; not evaluated and not considered safe"})
	}
	res.Notes = m.notes
	return res
}

func (i *Instance) isDeleteOnly() bool { return len(i.Actions) == 1 && i.Actions[0] == "delete" }

type mapper struct {
	// knownCIDRs holds, per security group, the ingress CIDRs that are known at
	// plan time even when other parts of a rule (a referenced group id) are not.
	knownCIDRs map[string]map[string]bool
	plan       *Plan
	ws         string
	at         time.Time
	byAddr     map[string]*Instance
	records    map[string]*domain.RawRecord // by address
	notes      []string
}

func (m *mapper) newRecord(in *Instance, typ string) *domain.RawRecord {
	r := &domain.RawRecord{
		Provider: "terraform", ScopeID: m.ws, Region: m.plan.Region(in.ProviderKey), Type: typ,
		NativeID: in.Address, Name: in.Address, Key: domain.TerraformKey(m.ws, in.Address),
		Data: map[string]any{}, FieldErrors: map[string]string{},
		Terraform: &domain.TerraformMeta{Address: in.Address, Mode: "managed", ProviderName: in.ProviderName,
			SourceType: in.Type, Actions: append([]string(nil), in.Actions...), Replace: in.Replace()},
		Collector: "terraform", Operation: "plan:" + in.Type, ObservedAt: m.at,
	}
	if r.Region == "" {
		r.Region = "unknown"
	}
	m.records[in.Address] = r
	return r
}

// cp copies a native attribute to a canonical path, translating plan markers to hints.
func cp(r *domain.RawRecord, in *Instance, canon, native string) {
	v, st := in.get(native)
	switch st {
	case stKnown:
		set(r, canon, v)
	case stUnknown:
		r.Unknown = append(r.Unknown, canon)
	case stSensitive:
		r.Redacted = append(r.Redacted, canon)
	}
}

// cpOpt is cp for optional, non-computed attributes where null means "not set".
func cpOpt(r *domain.RawRecord, in *Instance, canon, native string, unset any) {
	_, st := in.get(native)
	if st == stAbsent {
		set(r, canon, unset)
		return
	}
	cp(r, in, canon, native)
}

func set(r *domain.RawRecord, canon string, v any) {
	parts := strings.Split(canon, ".")
	cur := r.Data
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = v
	r.Unknown = remove(r.Unknown, canon)
	r.Redacted = remove(r.Redacted, canon)
}

func derived(r *domain.RawRecord, canon string) {
	if !containsStr(r.Derived, canon) {
		r.Derived = append(r.Derived, canon)
	}
}

func markUnknown(r *domain.RawRecord, canon string) {
	if !containsStr(r.Unknown, canon) {
		r.Unknown = append(r.Unknown, canon)
	}
}

func get(r *domain.RawRecord, canon string) (any, bool) {
	var cur any = r.Data
	for _, p := range strings.Split(canon, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = mm[p]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func tags(r *domain.RawRecord, in *Instance) {
	if _, st := in.get("tags_all"); st == stKnown {
		cp(r, in, "tags", "tags_all")
		return
	}
	cpOpt(r, in, "tags", "tags", map[string]any{})
}

// ---- S3 ------------------------------------------------------------------

func (m *mapper) bucket(in *Instance) {
	r := m.newRecord(in, "aws.s3.bucket")
	cp(r, in, "name", "bucket")
	if name, st := in.str("bucket"); st == stKnown {
		r.Name = name
		set(r, "arn", "arn:aws:s3:::"+name)
	} else {
		cp(r, in, "arn", "arn")
	}
	tags(r, in)
	// Inline (provider v3 style) configuration is used only when the user configured it.
	if in.configured("versioning") {
		if v, st := in.get("versioning.0.enabled"); st == stKnown {
			if b, _ := v.(bool); b {
				set(r, "versioning.status", "Enabled")
			} else {
				set(r, "versioning.status", "Disabled")
			}
		} else if st != stAbsent {
			markUnknown(r, "versioning.status")
		}
	}
	if in.configured("server_side_encryption_configuration") {
		cp(r, in, "encryption.sse_algorithm", "server_side_encryption_configuration.0.rule.0.apply_server_side_encryption_by_default.0.sse_algorithm")
		set(r, "encryption.source", "explicit")
	}
	if in.configured("policy") {
		if txt, st := in.str("policy"); st == stKnown {
			setPolicyStatus(r, txt)
		} else if st == stUnknown {
			markUnknown(r, "policy_status.is_public")
			markUnknown(r, "policy")
		}
	}
}

// setPolicyStatus records the bucket policy document (read by the IAM
// evaluator) and whether it is public.
func setPolicyStatus(r *domain.RawRecord, txt string) {
	if strings.TrimSpace(txt) == "" {
		set(r, "policy_status.is_public", false)
		set(r, "policy", map[string]any{})
		return
	}
	doc, err := iampolicy.Parse(txt)
	if err != nil {
		r.FieldErrors["policy_status.is_public"] = "POLICY_PARSE_ERROR"
		r.FieldErrors["policy"] = "POLICY_PARSE_ERROR"
		return
	}
	set(r, "policy", doc)
	public, determinable := iampolicy.PublicBucketPolicy(doc)
	if !determinable {
		markUnknown(r, "policy_status.is_public")
		return
	}
	set(r, "policy_status.is_public", public)
	derived(r, "policy_status.is_public")
}

func (m *mapper) accountPAB(in *Instance) {
	r := m.newRecord(in, "aws.s3.account_public_access_block")
	for _, f := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
		cp(r, in, f, f)
	}
}

func (m *mapper) bucketFor(in *Instance) *domain.RawRecord {
	addr, ok := m.resolve(in, "bucket", "aws_s3_bucket", "bucket")
	if !ok {
		m.notes = append(m.notes, fmt.Sprintf("%s: could not resolve the bucket it configures; not merged", in.Address))
		return nil
	}
	return m.records[addr]
}

func (m *mapper) mergeBucketPAB(in *Instance) {
	r := m.bucketFor(in)
	if r == nil {
		return
	}
	for _, f := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
		cp(r, in, "public_access_block."+f, f)
	}
}

func (m *mapper) mergeBucketVersioning(in *Instance) {
	r := m.bucketFor(in)
	if r == nil {
		return
	}
	cp(r, in, "versioning.status", "versioning_configuration.0.status")
}

func (m *mapper) mergeBucketSSE(in *Instance) {
	r := m.bucketFor(in)
	if r == nil {
		return
	}
	cp(r, in, "encryption.sse_algorithm", "rule.0.apply_server_side_encryption_by_default.0.sse_algorithm")
	set(r, "encryption.source", "explicit")
}

func (m *mapper) mergeBucketOwnership(in *Instance) {
	r := m.bucketFor(in)
	if r == nil {
		return
	}
	cp(r, in, "ownership.object_ownership", "rule.0.object_ownership")
}

func (m *mapper) mergeBucketPolicy(in *Instance) {
	r := m.bucketFor(in)
	if r == nil {
		return
	}
	txt, st := in.str("policy")
	switch st {
	case stKnown:
		setPolicyStatus(r, txt)
	case stSensitive:
		r.Redacted = append(r.Redacted, "policy_status.is_public", "policy")
	default:
		markUnknown(r, "policy_status.is_public")
		markUnknown(r, "policy")
	}
}

// finalizeBuckets applies documented AWS defaults: since January 2023 every new
// bucket is encrypted with SSE-S3, so missing explicit encryption is not "missing".
func (m *mapper) finalizeBuckets() {
	for _, r := range m.records {
		if r.Type != "aws.s3.bucket" {
			continue
		}
		if _, ok := get(r, "encryption.source"); !ok {
			set(r, "encryption.sse_algorithm", "AES256")
			set(r, "encryption.source", "aws_default")
			derived(r, "encryption.sse_algorithm")
		}
	}
}

// ---- EC2 -----------------------------------------------------------------

func (m *mapper) instance(in *Instance) {
	r := m.newRecord(in, "aws.ec2.instance")
	set(r, "state", "planned")
	cp(r, in, "instance_id", "id")
	if !m.publicIPFromSubnet(in, r) {
		cp(r, in, "network.public_ip", "associate_public_ip_address")
	}
	cp(r, in, "metadata_options.http_tokens", "metadata_options.0.http_tokens")
	cp(r, in, "metadata_options.http_endpoint", "metadata_options.0.http_endpoint")
	if a, ok := m.resolve(in, "subnet_id", "aws_subnet", "id"); ok {
		set(r, "links.subnet", domain.TerraformKey(m.ws, a))
	}
	if sgs := m.resolveAll(in, "vpc_security_group_ids", "aws_security_group"); len(sgs) > 0 {
		set(r, "links.security_groups", sgs)
	}
	if a, ok := m.resolve(in, "iam_instance_profile", "aws_iam_instance_profile", "name"); ok {
		set(r, "links.instance_profile", domain.TerraformKey(m.ws, a))
	}
	tags(r, in)
	// Block devices become volumes so EC2-03 applies uniformly.
	m.blockDevice(in, r, "root_block_device", 0)
	if list, st := in.get("ebs_block_device"); st == stKnown {
		if l, ok := list.([]any); ok {
			for i := range l {
				m.blockDevice(in, r, "ebs_block_device", i)
			}
		}
	}
}

func (m *mapper) blockDevice(in *Instance, inst *domain.RawRecord, block string, idx int) {
	native := fmt.Sprintf("%s.%d", block, idx)
	if _, st := in.get(native); st == stAbsent && !in.configured(block) {
		return
	}
	addr := fmt.Sprintf("%s.%s[%d]", in.Address, block, idx)
	r := &domain.RawRecord{
		Provider: "terraform", ScopeID: m.ws, Region: inst.Region, Type: "aws.ec2.volume",
		NativeID: addr, Name: addr, Key: domain.TerraformKey(m.ws, addr), Data: map[string]any{},
		FieldErrors: map[string]string{}, Terraform: inst.Terraform, Collector: "terraform",
		Operation: "plan:" + in.Type + "." + block, ObservedAt: m.at,
	}
	cp(r, in, "encrypted", native+".encrypted")
	set(r, "links.instances", []any{inst.Key})
	set(r, "tags", map[string]any{})
	m.records[addr] = r
}

func (m *mapper) volume(in *Instance) {
	r := m.newRecord(in, "aws.ec2.volume")
	cp(r, in, "volume_id", "id")
	cp(r, in, "encrypted", "encrypted")
	tags(r, in)
}

func (m *mapper) securityGroup(in *Instance) {
	r := m.newRecord(in, "aws.ec2.security_group")
	cp(r, in, "group_id", "id")
	cp(r, in, "group_name", "name")
	if a, ok := m.resolve(in, "vpc_id", "aws_vpc", "id"); ok {
		set(r, "links.vpc", domain.TerraformKey(m.ws, a))
	}
	for _, dir := range []string{"ingress", "egress"} {
		v, st := in.get(dir)
		switch {
		case st == stKnown:
			rules, ok := inlineRules(v)
			if dir == "ingress" && ok {
				for i, rule := range rules {
					o, _ := rule.(map[string]any)
					for src, attr := range map[string]string{"cidr_ipv4": "cidr_blocks", "cidr_ipv6": "ipv6_cidr_blocks"} {
						if !subtreeMarked(in.Unknown, fmt.Sprintf("%s.%d.%s", dir, i, attr)) {
							m.addKnownCIDRs(in.Address, o[src])
						}
					}
				}
			}
			if !ok || subtreeMarked(in.Unknown, dir) {
				markUnknown(r, dir)
				continue
			}
			set(r, dir, rules)
		case (st == stUnknown || st == stAbsent) && !in.configured(dir):
			// Terraform manages no inline rules and removes AWS's default egress rule:
			// the inline set is empty; standalone rule resources are merged later.
			set(r, dir, []any{})
		case st == stSensitive:
			r.Redacted = append(r.Redacted, dir)
		default:
			markUnknown(r, dir)
		}
	}
	tags(r, in)
}

func (m *mapper) addKnownCIDRs(sgAddr string, v any) {
	list, _ := v.([]any)
	for _, x := range list {
		c, ok := x.(string)
		if !ok || c == "" {
			continue
		}
		if m.knownCIDRs == nil {
			m.knownCIDRs = map[string]map[string]bool{}
		}
		if m.knownCIDRs[sgAddr] == nil {
			m.knownCIDRs[sgAddr] = map[string]bool{}
		}
		m.knownCIDRs[sgAddr][c] = true
	}
}

// finalizeKnownCIDRs records, on every planned security group, the ingress CIDRs
// known at plan time. Rules only allow, so one known open CIDR demonstrates the
// exposure even when another part of the rule set is unknown until apply.
func (m *mapper) finalizeKnownCIDRs() {
	for addr, r := range m.records {
		if r.Type != "aws.ec2.security_group" {
			continue
		}
		cidrs := make([]string, 0, len(m.knownCIDRs[addr]))
		for c := range m.knownCIDRs[addr] {
			cidrs = append(cidrs, c)
		}
		sort.Strings(cidrs)
		set(r, "known_ingress_cidrs", cidrs)
	}
}

func inlineRules(v any) ([]any, bool) {
	list, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]any, 0, len(list))
	for _, x := range list {
		o, ok := x.(map[string]any)
		if !ok {
			return nil, false
		}
		out = append(out, map[string]any{
			"protocol":                  o["protocol"],
			"from_port":                 o["from_port"],
			"to_port":                   o["to_port"],
			"cidr_ipv4":                 nz(o["cidr_blocks"]),
			"cidr_ipv6":                 nz(o["ipv6_cidr_blocks"]),
			"description":               nzs(o["description"]),
			"source_security_group_ids": nz(o["security_groups"]),
		})
	}
	return out, true
}

func nz(v any) any {
	if v == nil {
		return []any{}
	}
	return v
}

func nzs(v any) any {
	if v == nil {
		return ""
	}
	return v
}

func (m *mapper) appendRule(sgAddr, dir string, rule map[string]any, unknown bool) {
	r := m.records[sgAddr]
	if r == nil {
		return
	}
	if unknown {
		markUnknown(r, dir)
		return
	}
	if containsStr(r.Unknown, dir) || containsStr(r.Redacted, dir) {
		return
	}
	cur, _ := get(r, dir)
	list, _ := cur.([]any)
	set(r, dir, append(list, rule))
}

func (m *mapper) mergeSGRule(in *Instance) {
	sg, ok := m.resolve(in, "security_group_id", "aws_security_group", "id")
	if !ok {
		m.notes = append(m.notes, in.Address+": security group not resolved; rule not merged")
		return
	}
	typ, _ := in.str("type")
	dir := "ingress"
	if typ == "egress" {
		dir = "egress"
	}
	unknown := false
	for _, a := range []string{"cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol"} {
		if _, st := in.get(a); st == stUnknown || st == stSensitive {
			unknown = true
		}
	}
	v := in.Values
	if dir == "ingress" {
		for _, a := range []string{"cidr_blocks", "ipv6_cidr_blocks"} {
			if _, st := in.get(a); st == stKnown {
				m.addKnownCIDRs(sg, v[a])
			}
		}
	}
	m.appendRule(sg, dir, map[string]any{
		"protocol": v["protocol"], "from_port": v["from_port"], "to_port": v["to_port"],
		"cidr_ipv4": nz(v["cidr_blocks"]), "cidr_ipv6": nz(v["ipv6_cidr_blocks"]),
		"description": nzs(v["description"]), "source_security_group_ids": srcList(v["source_security_group_id"]),
	}, unknown)
}

func (m *mapper) mergeVPCSGRule(in *Instance, dir string) {
	sg, ok := m.resolve(in, "security_group_id", "aws_security_group", "id")
	if !ok {
		m.notes = append(m.notes, in.Address+": security group not resolved; rule not merged")
		return
	}
	unknown := false
	for _, a := range []string{"cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol"} {
		if _, st := in.get(a); st == stUnknown || st == stSensitive {
			unknown = true
		}
	}
	v := in.Values
	if dir == "ingress" {
		for _, a := range []string{"cidr_ipv4", "cidr_ipv6"} {
			if _, st := in.get(a); st == stKnown {
				m.addKnownCIDRs(sg, srcList(v[a]))
			}
		}
	}
	m.appendRule(sg, dir, map[string]any{
		"protocol": v["ip_protocol"], "from_port": v["from_port"], "to_port": v["to_port"],
		"cidr_ipv4": srcList(v["cidr_ipv4"]), "cidr_ipv6": srcList(v["cidr_ipv6"]),
		"description": nzs(v["description"]), "source_security_group_ids": srcList(v["referenced_security_group_id"]),
	}, unknown)
}

func srcList(v any) []any {
	if s, ok := v.(string); ok && s != "" {
		return []any{s}
	}
	return []any{}
}

// publicIPFromSubnet: when the code does not set associate_public_ip_address, AWS
// assigns a public IPv4 address at launch if the subnet has MapPublicIpOnLaunch
// (documented behaviour). With the subnet's setting known in the plan, the value is
// recorded as derived (MEDIUM confidence); otherwise the attribute stays as planned.
func (m *mapper) publicIPFromSubnet(in *Instance, r *domain.RawRecord) bool {
	if in.configured("associate_public_ip_address") {
		return false
	}
	if _, st := in.get("associate_public_ip_address"); st == stKnown || st == stSensitive {
		return false
	}
	a, ok := m.resolve(in, "subnet_id", "aws_subnet", "id")
	if !ok || m.byAddr[a] == nil {
		return false
	}
	v, st := m.byAddr[a].get("map_public_ip_on_launch")
	b, isBool := v.(bool)
	if st != stKnown || !isBool {
		return false
	}
	set(r, "network.public_ip", b)
	r.Derived = append(r.Derived, "network.public_ip")
	return true
}

func (m *mapper) subnet(in *Instance) {
	r := m.newRecord(in, "aws.ec2.subnet")
	cp(r, in, "subnet_id", "id")
	cp(r, in, "map_public_ip_on_launch", "map_public_ip_on_launch")
	if a, ok := m.resolve(in, "vpc_id", "aws_vpc", "id"); ok {
		set(r, "links.vpc", domain.TerraformKey(m.ws, a))
	}
	tags(r, in)
}

func (m *mapper) vpc(in *Instance) {
	r := m.newRecord(in, "aws.ec2.vpc")
	cp(r, in, "vpc_id", "id")
	set(r, "is_default", false)
	tags(r, in)
}

// ---- IAM -----------------------------------------------------------------

func (m *mapper) role(in *Instance) {
	r := m.newRecord(in, "aws.iam.role")
	cp(r, in, "role_name", "name")
	if n, st := in.str("name"); st == stKnown {
		r.Name = n
	}
	cp(r, in, "arn", "arn")
	cpOpt(r, in, "path", "path", "/")
	cpOpt(r, in, "permissions_boundary_arn", "permissions_boundary", "")
	policyField(r, in, "trust_policy", "assume_role_policy")
	tags(r, in)
	// Inline policies declared on the role.
	inline := []any{}
	unknownInline := false
	if v, st := in.get("inline_policy"); st == stKnown {
		if list, ok := v.([]any); ok {
			for i, x := range list {
				o, _ := x.(map[string]any)
				txt, pst := in.str(fmt.Sprintf("inline_policy.%d.policy", i))
				if pst != stKnown {
					unknownInline = true
					continue
				}
				if txt == "" {
					continue
				}
				doc, err := iampolicy.Parse(txt)
				if err != nil {
					r.FieldErrors["inline_policies"] = "POLICY_PARSE_ERROR"
					continue
				}
				inline = append(inline, map[string]any{"name": o["name"], "document": doc})
			}
		}
	} else if st == stUnknown && in.configured("inline_policy") {
		unknownInline = true
	}
	if unknownInline {
		markUnknown(r, "inline_policies")
	} else {
		set(r, "inline_policies", inline)
	}
	arns := []any{}
	if in.configured("managed_policy_arns") {
		v, st := in.get("managed_policy_arns")
		switch st {
		case stKnown:
			if l, ok := v.([]any); ok {
				arns = append(arns, l...)
			}
		case stUnknown:
			markUnknown(r, "attached_policy_arns")
		}
	}
	if !containsStr(r.Unknown, "attached_policy_arns") {
		set(r, "attached_policy_arns", arns)
	}
	set(r, "links.attached_policies", []any{})
}

func policyField(r *domain.RawRecord, in *Instance, canon, native string) {
	txt, st := in.str(native)
	switch st {
	case stKnown:
		doc, err := iampolicy.Parse(txt)
		if err != nil {
			r.FieldErrors[canon] = "POLICY_PARSE_ERROR"
			return
		}
		set(r, canon, doc)
	case stUnknown:
		markUnknown(r, canon)
	case stSensitive:
		r.Redacted = append(r.Redacted, canon)
	}
}

func (m *mapper) roleFor(in *Instance) *domain.RawRecord {
	addr, ok := m.resolve(in, "role", "aws_iam_role", "name")
	if !ok {
		m.notes = append(m.notes, in.Address+": role not resolved; not merged")
		return nil
	}
	return m.records[addr]
}

func (m *mapper) mergeRolePolicy(in *Instance) {
	r := m.roleFor(in)
	if r == nil || containsStr(r.Unknown, "inline_policies") {
		return
	}
	txt, st := in.str("policy")
	if st != stKnown {
		markUnknown(r, "inline_policies")
		return
	}
	doc, err := iampolicy.Parse(txt)
	if err != nil {
		r.FieldErrors["inline_policies"] = "POLICY_PARSE_ERROR"
		return
	}
	name, _ := in.str("name")
	cur, _ := get(r, "inline_policies")
	list, _ := cur.([]any)
	set(r, "inline_policies", append(list, map[string]any{"name": name, "document": doc}))
}

func (m *mapper) mergeRoleAttachment(in *Instance) {
	r := m.roleFor(in)
	if r == nil {
		return
	}
	if pa, ok := m.resolve(in, "policy_arn", "aws_iam_policy", "arn"); ok {
		cur, _ := get(r, "links.attached_policies")
		list, _ := cur.([]any)
		set(r, "links.attached_policies", append(list, domain.TerraformKey(m.ws, pa)))
		return
	}
	arn, st := in.str("policy_arn")
	if st != stKnown {
		markUnknown(r, "attached_policy_arns")
		return
	}
	if containsStr(r.Unknown, "attached_policy_arns") {
		return
	}
	cur, _ := get(r, "attached_policy_arns")
	list, _ := cur.([]any)
	set(r, "attached_policy_arns", append(list, arn))
}

func (m *mapper) policy(in *Instance) {
	r := m.newRecord(in, "aws.iam.policy")
	cp(r, in, "policy_name", "name")
	if n, st := in.str("name"); st == stKnown {
		r.Name = n
	}
	cp(r, in, "arn", "arn")
	set(r, "aws_managed", false)
	r.NotApplic = append(r.NotApplic, "default_version_id")
	policyField(r, in, "document", "policy")
}

func (m *mapper) instanceProfile(in *Instance) {
	r := m.newRecord(in, "aws.iam.instance_profile")
	cp(r, in, "name", "name")
	cp(r, in, "arn", "arn")
	if a, ok := m.resolve(in, "role", "aws_iam_role", "name"); ok {
		set(r, "links.roles", []any{domain.TerraformKey(m.ws, a)})
	} else {
		markUnknown(r, "links.roles")
	}
}

// ---- RDS / CloudTrail ---------------------------------------------------------

func (m *mapper) dbInstance(in *Instance) {
	r := m.newRecord(in, "aws.rds.instance")
	cp(r, in, "identifier", "identifier")
	if n, st := in.str("identifier"); st == stKnown {
		r.Name = n
	}
	cp(r, in, "arn", "arn")
	cp(r, in, "engine", "engine")
	cp(r, in, "publicly_accessible", "publicly_accessible")
	cp(r, in, "storage_encrypted", "storage_encrypted")
	cp(r, in, "backup_retention_period", "backup_retention_period")
	cp(r, in, "deletion_protection", "deletion_protection")
	if sgs := m.resolveAll(in, "vpc_security_group_ids", "aws_security_group"); len(sgs) > 0 {
		set(r, "links.security_groups", sgs)
	}
	tags(r, in)
}

func (m *mapper) trail(in *Instance) {
	r := m.newRecord(in, "aws.cloudtrail.trail")
	cp(r, in, "name", "name")
	if n, st := in.str("name"); st == stKnown {
		r.Name = n
	}
	cp(r, in, "arn", "arn")
	cp(r, in, "is_logging", "enable_logging")
	cp(r, in, "is_multi_region_trail", "is_multi_region_trail")
	cp(r, in, "log_file_validation_enabled", "enable_log_file_validation")
	set(r, "home_region", r.Region)
	tags(r, in)
}

// ---- reference resolution -------------------------------------------------

// resolve finds the single instance of targetType referenced by attr, first via
// configuration references in the same module instance, then by matching the
// attribute's known value against the target's matchAttr.
func (m *mapper) resolve(in *Instance, attr, targetType, matchAttr string) (string, bool) {
	cands := m.refCandidates(in, attr, targetType)
	if len(cands) == 1 {
		return cands[0], true
	}
	if len(cands) > 1 {
		// count/for_each on both sides: prefer the same instance key.
		key := instanceKey(in.Address)
		for _, c := range cands {
			if instanceKey(c) == key {
				return c, true
			}
		}
	}
	val, st := in.str(attr)
	if st != stKnown || val == "" {
		return "", false
	}
	var match []string
	for addr, t := range m.byAddr {
		if t.Type != targetType {
			continue
		}
		for _, a := range []string{matchAttr, "id", "name", "arn"} {
			if v, s := t.str(a); s == stKnown && v == val {
				match = append(match, addr)
				break
			}
		}
	}
	if len(match) == 1 {
		return match[0], true
	}
	return "", false
}

// resolveAll returns canonical keys for every referenced target of a list attribute.
func (m *mapper) resolveAll(in *Instance, attr, targetType string) []any {
	var out []any
	seen := map[string]bool{}
	for _, c := range m.refCandidates(in, attr, targetType) {
		k := domain.TerraformKey(m.ws, c)
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func (m *mapper) refCandidates(in *Instance, attr, targetType string) []string {
	var out []string
	seen := map[string]bool{}
	for _, ref := range in.References[attr] {
		parts := strings.Split(ref, ".")
		if len(parts) < 2 || parts[0] != targetType {
			continue
		}
		name, idx := splitIndex(parts[1])
		for addr, t := range m.byAddr {
			if t.Type != targetType || t.ModuleAddr != in.ModuleAddr || t.Name != name {
				continue
			}
			if idx != "" && instanceKey(addr) != idx {
				continue
			}
			if !seen[addr] {
				seen[addr] = true
				out = append(out, addr)
			}
		}
	}
	sort.Strings(out)
	return out
}

func splitIndex(s string) (string, string) {
	i := strings.Index(s, "[")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i:]
}

// instanceKey returns the trailing [key] of an address, or "".
func instanceKey(addr string) string {
	if !strings.HasSuffix(addr, "]") {
		return ""
	}
	i := strings.LastIndex(addr, "[")
	if i < 0 {
		return ""
	}
	return addr[i:]
}

func remove(list []string, s string) []string {
	out := list[:0]
	for _, x := range list {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
