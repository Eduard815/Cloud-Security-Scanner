package terraform

// Coverage extension (ADR-0011): Terraform resources for the new AWS types.
// An attribute the provider documents with a default, when absent from a
// (static) plan, is recorded with that default as derived; a policy or child
// resource that the plan does not contain stays UNKNOWN, since it may be
// managed elsewhere.

import (
	"strconv"
	"strings"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

// parentMore maps a parent resource type to its mapper; childMore merges.
func (m *mapper) parentMore(in *Instance) bool {
	switch in.Type {
	case "aws_kms_key":
		m.kmsKey(in)
	case "aws_lambda_function":
		m.lambdaFunction(in)
	case "aws_dynamodb_table":
		m.dynamoTable(in)
	case "aws_sqs_queue":
		m.sqsQueue(in)
	case "aws_sns_topic":
		m.snsTopic(in)
	case "aws_lb", "aws_alb":
		m.loadBalancer(in)
	case "aws_ecr_repository":
		m.ecrRepository(in)
	case "aws_eks_cluster":
		m.eksCluster(in)
	case "aws_iam_account_password_policy":
		r := m.newRecord(in, "aws.iam.password_policy")
		set(r, "exists", true)
		cpDefault(r, in, "minimum_password_length", "minimum_password_length", float64(6))
		// IAM: without PasswordReusePrevention, previous passwords may be reused (0).
		cpDefault(r, in, "password_reuse_prevention", "password_reuse_prevention", float64(0))
	case "aws_ebs_encryption_by_default":
		r := m.newRecord(in, "aws.ec2.account_settings")
		cpDefault(r, in, "ebs_encryption_by_default", "enabled", true)
	case "aws_guardduty_detector":
		r := m.newRecord(in, "aws.guardduty.region_status")
		cpDefault(r, in, "enabled", "enable", true)
		set(r, "detector_count", float64(1))
	case "aws_config_configuration_recorder":
		r := m.newRecord(in, "aws.config.region_status")
		cpDefault(r, in, "all_supported", "recording_group.0.all_supported", true)
	case "aws_cloudfront_distribution":
		m.cloudfront(in)
	default:
		return false
	}
	return true
}

// childTypes are merged into their parents after every parent exists.
var childTypes = map[string]bool{
	"aws_lambda_permission": true, "aws_lambda_function_url": true, "aws_sqs_queue_policy": true, "aws_sns_topic_policy": true,
	"aws_lb_listener": true, "aws_alb_listener": true, "aws_ecr_repository_policy": true, "aws_config_configuration_recorder_status": true,
}

func (m *mapper) childMore(in *Instance) {
	switch in.Type {
	case "aws_lambda_permission":
		m.lambdaPermission(in)
	case "aws_lambda_function_url":
		if r := m.parentOf(in, "function_name", "function_name", "aws_lambda_function"); r != nil {
			cp(r, in, "url_auth_type", "authorization_type")
		}
	case "aws_sqs_queue_policy":
		if r := m.parentOf(in, "queue_url", "url", "aws_sqs_queue"); r != nil {
			policyPublic(r, in, "policy")
		}
	case "aws_sns_topic_policy":
		if r := m.parentOf(in, "arn", "arn", "aws_sns_topic"); r != nil {
			policyPublic(r, in, "policy")
		}
	case "aws_ecr_repository_policy":
		if r := m.parentOf(in, "repository", "name", "aws_ecr_repository"); r != nil {
			policyPublic(r, in, "policy")
		}
	case "aws_lb_listener", "aws_alb_listener":
		m.listener(in)
	case "aws_config_configuration_recorder_status":
		if r := m.parentOf(in, "name", "name", "aws_config_configuration_recorder"); r != nil {
			cp(r, in, "recording", "is_enabled")
		}
	}
}

// parentOf resolves the parent record a child resource configures.
func (m *mapper) parentOf(in *Instance, attr, match string, types ...string) *domain.RawRecord {
	for _, t := range types {
		if addr, ok := m.resolve(in, attr, t, match); ok {
			if r := m.records[addr]; r != nil {
				return r
			}
		}
	}
	m.notes = append(m.notes, in.Address+": could not resolve the resource it configures; not merged")
	return nil
}

// cpDefault copies an attribute; when the configuration does not set it (absent,
// or "known after apply" for an optional+computed attribute) it records the
// documented default as derived (MEDIUM confidence).
func cpDefault(r *domain.RawRecord, in *Instance, canon, native string, def any) {
	_, st := in.get(native)
	top, _, _ := strings.Cut(native, ".")
	if st == stAbsent || (st == stUnknown && !in.configured(top)) {
		set(r, canon, def)
		derived(r, canon)
		return
	}
	cp(r, in, canon, native)
}

// policyPublic records policy_public from a policy attribute.
func policyPublic(r *domain.RawRecord, in *Instance, attr string) {
	txt, st := in.str(attr)
	switch st {
	case stKnown:
		if strings.TrimSpace(txt) == "" {
			set(r, "policy_public", false)
			return
		}
		doc, err := iampolicy.Parse(txt)
		if err != nil {
			r.FieldErrors["policy_public"] = "POLICY_PARSE_ERROR"
			return
		}
		if public, ok := iampolicy.PublicPolicy(doc); ok {
			set(r, "policy_public", public)
		} else {
			markUnknown(r, "policy_public")
		}
	case stSensitive:
		r.Redacted = append(r.Redacted, "policy_public")
	default:
		markUnknown(r, "policy_public")
	}
}

func named(r *domain.RawRecord, in *Instance, canon, native string) {
	cp(r, in, canon, native)
	if n, st := in.str(native); st == stKnown && n != "" {
		r.Name = n
	}
}

func (m *mapper) kmsKey(in *Instance) {
	r := m.newRecord(in, "aws.kms.key")
	cp(r, in, "key_id", "key_id")
	cp(r, in, "arn", "arn")
	set(r, "key_manager", "CUSTOMER")
	cpDefault(r, in, "key_spec", "customer_master_key_spec", "SYMMETRIC_DEFAULT")
	cpDefault(r, in, "rotation_enabled", "enable_key_rotation", false)
	if v, st := in.get("is_enabled"); st == stKnown {
		if b, _ := v.(bool); b {
			set(r, "key_state", "Enabled")
		} else {
			set(r, "key_state", "Disabled")
		}
	} else if st == stAbsent {
		set(r, "key_state", "Enabled")
		derived(r, "key_state")
	} else {
		markUnknown(r, "key_state")
	}
	// Without a policy argument KMS attaches the default key policy, which
	// grants the account only (AWS KMS Developer Guide): not public.
	if in.configured("policy") {
		policyPublic(r, in, "policy")
	} else {
		set(r, "policy_public", false)
		derived(r, "policy_public")
	}
	tags(r, in)
}

func (m *mapper) lambdaFunction(in *Instance) {
	r := m.newRecord(in, "aws.lambda.function")
	named(r, in, "function_name", "function_name")
	cp(r, in, "arn", "arn")
	cp(r, in, "runtime", "runtime")
	tags(r, in)
}

// lambdaPermission: a statement for principal "*" without source_arn,
// source_account or principal_org_id lets anyone invoke the function.
func (m *mapper) lambdaPermission(in *Instance) {
	r := m.parentOf(in, "function_name", "function_name", "aws_lambda_function")
	if r == nil {
		return
	}
	p, st := in.str("principal")
	if st != stKnown {
		markUnknown(r, "policy_public")
		return
	}
	public := p == "*"
	for _, a := range []string{"source_arn", "source_account", "principal_org_id"} {
		v, s := in.str(a)
		if s == stUnknown {
			markUnknown(r, "policy_public")
			return
		}
		if s == stKnown && v != "" {
			public = false
		}
	}
	if cur, ok := get(r, "policy_public"); ok && cur == true {
		return
	}
	set(r, "policy_public", public)
}

func (m *mapper) dynamoTable(in *Instance) {
	r := m.newRecord(in, "aws.dynamodb.table")
	named(r, in, "table_name", "name")
	cp(r, in, "arn", "arn")
	cpDefault(r, in, "point_in_time_recovery", "point_in_time_recovery.0.enabled", false)
	tags(r, in)
}

func (m *mapper) sqsQueue(in *Instance) {
	r := m.newRecord(in, "aws.sqs.queue")
	named(r, in, "queue_name", "name")
	cp(r, in, "arn", "arn")
	cpOpt(r, in, "kms_master_key_id", "kms_master_key_id", "")
	if _, st := in.get("sqs_managed_sse_enabled"); st == stKnown {
		cp(r, in, "sse_sqs_enabled", "sqs_managed_sse_enabled")
	} else if k, s := in.str("kms_master_key_id"); s == stAbsent || (s == stKnown && k == "") {
		// New queues get SSE-SQS unless a KMS key is set (SQS Developer Guide, 2022).
		set(r, "sse_sqs_enabled", true)
		derived(r, "sse_sqs_enabled")
	} else {
		markUnknown(r, "sse_sqs_enabled")
	}
	if in.configured("policy") {
		policyPublic(r, in, "policy")
	}
	tags(r, in)
}

func (m *mapper) snsTopic(in *Instance) {
	r := m.newRecord(in, "aws.sns.topic")
	named(r, in, "name", "name")
	cp(r, in, "arn", "arn")
	cpOpt(r, in, "kms_master_key_id", "kms_master_key_id", "")
	// Without a policy argument SNS sets the default topic policy, which
	// allows the topic owner's account only (SNS Developer Guide).
	if in.configured("policy") {
		policyPublic(r, in, "policy")
	} else {
		set(r, "policy_public", false)
		derived(r, "policy_public")
	}
	tags(r, in)
}

func (m *mapper) loadBalancer(in *Instance) {
	r := m.newRecord(in, "aws.elbv2.load_balancer")
	named(r, in, "name", "name")
	cp(r, in, "arn", "arn")
	cpDefault(r, in, "type", "load_balancer_type", "application")
	if v, st := in.get("internal"); st == stKnown {
		if b, _ := v.(bool); b {
			set(r, "scheme", "internal")
		} else {
			set(r, "scheme", "internet-facing")
		}
	} else if st == stAbsent {
		set(r, "scheme", "internet-facing")
		derived(r, "scheme")
	} else {
		markUnknown(r, "scheme")
	}
	cpDefault(r, in, "drop_invalid_header_fields", "drop_invalid_header_fields", false)
	cpDefault(r, in, "access_logs_enabled", "access_logs.0.enabled", false)
	tags(r, in)
}

func (m *mapper) listener(in *Instance) {
	r := m.parentOf(in, "load_balancer_arn", "arn", "aws_lb", "aws_alb")
	if r == nil {
		return
	}
	proto, ps := in.str("protocol")
	typ, ts := in.str("default_action.0.type")
	if ps == stUnknown || ts == stUnknown {
		markUnknown(r, "listeners")
		return
	}
	if ps == stAbsent {
		proto = "HTTP" // provider default for application load balancers
	}
	redirect := false
	if typ == "redirect" {
		p, _ := in.str("default_action.0.redirect.0.protocol")
		redirect = strings.EqualFold(p, "HTTPS")
	}
	port, _ := in.get("port")
	list, _ := get(r, "listeners")
	l, _ := list.([]any)
	set(r, "listeners", append(l, map[string]any{"protocol": strings.ToUpper(proto), "port": port, "redirects_to_https": redirect}))
}

func (m *mapper) ecrRepository(in *Instance) {
	r := m.newRecord(in, "aws.ecr.repository")
	named(r, in, "name", "name")
	cp(r, in, "arn", "arn")
	cpDefault(r, in, "image_tag_mutability", "image_tag_mutability", "MUTABLE")
	cpDefault(r, in, "scan_on_push", "image_scanning_configuration.0.scan_on_push", false)
	tags(r, in)
}

func (m *mapper) eksCluster(in *Instance) {
	r := m.newRecord(in, "aws.eks.cluster")
	named(r, in, "name", "name")
	cp(r, in, "arn", "arn")
	cpDefault(r, in, "endpoint_public_access", "vpc_config.0.endpoint_public_access", true)
	if v, st := in.get("vpc_config.0.public_access_cidrs"); st == stKnown && len(strs(v)) > 0 {
		cp(r, in, "public_access_cidrs", "vpc_config.0.public_access_cidrs")
	} else if st == stUnknown {
		markUnknown(r, "public_access_cidrs")
	} else {
		// EKS documents 0.0.0.0/0 as the default when no CIDR is given (an empty list included).
		set(r, "public_access_cidrs", []any{"0.0.0.0/0"})
		derived(r, "public_access_cidrs")
	}
	// A customer-managed KMS key in encryption_config (EKS encrypts API data with
	// an AWS-owned key otherwise). An unknown key ARN still names a key.
	if list, st := in.get("encryption_config"); st == stKnown {
		cmk := false
		if l, ok := list.([]any); ok {
			for i := range l {
				if _, ks := in.get("encryption_config." + itoa(i) + ".provider.0.key_arn"); ks == stKnown || ks == stUnknown {
					cmk = true
				}
			}
		}
		set(r, "secrets_encryption", cmk)
	} else if st == stAbsent {
		set(r, "secrets_encryption", false)
	} else {
		markUnknown(r, "secrets_encryption")
	}
	cpOpt(r, in, "enabled_log_types", "enabled_cluster_log_types", []any{})
	tags(r, in)
}

func (m *mapper) cloudfront(in *Instance) {
	r := m.newRecord(in, "aws.cloudfront.distribution")
	cp(r, in, "id", "id")
	cp(r, in, "arn", "arn")
	var pols []any
	v, st := in.str("default_cache_behavior.0.viewer_protocol_policy")
	if st != stKnown {
		markUnknown(r, "viewer_protocol_policies")
		tags(r, in)
		return
	}
	pols = append(pols, v)
	if list, s := in.get("ordered_cache_behavior"); s == stKnown {
		l, _ := list.([]any)
		for i := range l {
			p, ps := in.str("ordered_cache_behavior." + itoa(i) + ".viewer_protocol_policy")
			if ps != stKnown {
				markUnknown(r, "viewer_protocol_policies")
				tags(r, in)
				return
			}
			pols = append(pols, p)
		}
	}
	set(r, "viewer_protocol_policies", pols)
	tags(r, in)
}

func strs(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func itoa(i int) string { return strconv.Itoa(i) }
