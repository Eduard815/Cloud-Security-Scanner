package terraform

// Unit tests on hand-written plan JSON: the coverage-extension resource types.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type tfRes struct {
	addr   string
	values map[string]any
	refs   map[string][]string // attribute -> references (configuration)
}

func planOf(t *testing.T, rs ...tfRes) *Plan {
	t.Helper()
	var planned, changes, conf []any
	for _, r := range rs {
		typ := r.addr[:strings.Index(r.addr, ".")]
		name := r.addr[strings.Index(r.addr, ".")+1:]
		base := map[string]any{"address": r.addr, "mode": "managed", "type": typ, "name": name, "provider_name": "registry.terraform.io/hashicorp/aws"}
		pv := map[string]any{"values": r.values}
		ch := map[string]any{"change": map[string]any{"actions": []any{"create"}, "before": nil, "after": r.values, "after_unknown": map[string]any{}}}
		exprs := map[string]any{}
		for k := range r.values {
			exprs[k] = map[string]any{"constant_value": r.values[k]}
		}
		for k, v := range r.refs {
			exprs[k] = map[string]any{"references": v}
		}
		cf := map[string]any{"address": r.addr, "mode": "managed", "type": typ, "name": name, "provider_config_key": "aws", "expressions": exprs}
		for k, v := range base {
			pv[k], ch[k] = v, v
		}
		planned, changes, conf = append(planned, pv), append(changes, ch), append(conf, cf)
	}
	body, _ := json.Marshal(map[string]any{"format_version": "1.2", "terraform_version": "1.17.3",
		"planned_values": map[string]any{"root_module": map[string]any{"resources": planned}}, "resource_changes": changes,
		"configuration": map[string]any{"provider_config": map[string]any{"aws": map[string]any{"name": "aws", "expressions": map[string]any{"region": map[string]any{"constant_value": "eu-central-1"}}}},
			"root_module": map[string]any{"resources": conf}}})
	p, err := Decode(strings.NewReader(string(body)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCoverageExtensionTypes(t *testing.T) {
	p := planOf(t,
		tfRes{addr: "aws_kms_key.k", values: map[string]any{"description": "k"}},
		tfRes{addr: "aws_lambda_function.fn", values: map[string]any{"function_name": "fn", "runtime": "python3.12"}},
		tfRes{addr: "aws_lambda_permission.any", values: map[string]any{"principal": "*", "action": "lambda:InvokeFunction"}, refs: map[string][]string{"function_name": {"aws_lambda_function.fn.function_name", "aws_lambda_function.fn"}}},
		tfRes{addr: "aws_lambda_function_url.u", values: map[string]any{"authorization_type": "NONE"}, refs: map[string][]string{"function_name": {"aws_lambda_function.fn.function_name", "aws_lambda_function.fn"}}},
		tfRes{addr: "aws_sqs_queue.q", values: map[string]any{"name": "jobs"}},
		tfRes{addr: "aws_dynamodb_table.t", values: map[string]any{"name": "orders"}},
		tfRes{addr: "aws_lb.web", values: map[string]any{"name": "web", "internal": false}},
		tfRes{addr: "aws_lb_listener.http", values: map[string]any{"protocol": "HTTP", "port": 80, "default_action": []any{map[string]any{"type": "forward"}}}, refs: map[string][]string{"load_balancer_arn": {"aws_lb.web.arn", "aws_lb.web"}}},
		tfRes{addr: "aws_eks_cluster.c", values: map[string]any{"name": "prod", "vpc_config": []any{map[string]any{"endpoint_public_access": true}}}},
		tfRes{addr: "aws_cloudfront_distribution.d", values: map[string]any{"default_cache_behavior": []any{map[string]any{"viewer_protocol_policy": "allow-all"}}}},
	)
	got := byAddr(Map(p, "ws", time.Unix(0, 0)))
	check := func(addr, field string, want any, derivedWant bool) {
		t.Helper()
		r := got[addr]
		v, _ := get(&r, field)
		if b, _ := json.Marshal(v); string(b) != mustJSON(want) {
			t.Errorf("%s %s = %v, want %v", addr, field, v, want)
		}
		if containsStr(r.Derived, field) != derivedWant {
			t.Errorf("%s %s derived = %v", addr, field, !derivedWant)
		}
	}
	check("aws_kms_key.k", "policy_public", false, true)
	check("aws_kms_key.k", "rotation_enabled", false, true)
	check("aws_kms_key.k", "key_spec", "SYMMETRIC_DEFAULT", true)
	check("aws_lambda_function.fn", "policy_public", true, false)
	check("aws_lambda_function.fn", "url_auth_type", "NONE", false)
	check("aws_sqs_queue.q", "sse_sqs_enabled", true, true)
	check("aws_sqs_queue.q", "kms_master_key_id", "", false)
	check("aws_dynamodb_table.t", "point_in_time_recovery", false, true)
	check("aws_lb.web", "scheme", "internet-facing", false)
	check("aws_lb.web", "listeners", []any{map[string]any{"port": 80, "protocol": "HTTP", "redirects_to_https": false}}, false)
	check("aws_eks_cluster.c", "public_access_cidrs", []any{"0.0.0.0/0"}, true)
	check("aws_eks_cluster.c", "secrets_encryption", false, false)
	check("aws_cloudfront_distribution.d", "viewer_protocol_policies", []any{"allow-all"}, false)
	if q := got["aws_sqs_queue.q"]; func() bool { _, ok := get(&q, "policy_public"); return ok }() {
		t.Error("a queue policy the plan does not contain must stay UNKNOWN")
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

func TestComputedDefaultsWhenNotConfigured(t *testing.T) {
	body := `{"format_version":"1.2","terraform_version":"1.17.3",
	"planned_values":{"root_module":{"resources":[
	 {"address":"aws_iam_account_password_policy.p","mode":"managed","type":"aws_iam_account_password_policy","name":"p","provider_name":"registry.terraform.io/hashicorp/aws","values":{"minimum_password_length":8}},
	 {"address":"aws_iam_account_password_policy.q","mode":"managed","type":"aws_iam_account_password_policy","name":"q","provider_name":"registry.terraform.io/hashicorp/aws","values":{"minimum_password_length":14}}]}},
	"resource_changes":[
	 {"address":"aws_iam_account_password_policy.p","mode":"managed","type":"aws_iam_account_password_policy","name":"p","provider_name":"registry.terraform.io/hashicorp/aws",
	  "change":{"actions":["create"],"before":null,"after":{"minimum_password_length":8},"after_unknown":{"password_reuse_prevention":true}}},
	 {"address":"aws_iam_account_password_policy.q","mode":"managed","type":"aws_iam_account_password_policy","name":"q","provider_name":"registry.terraform.io/hashicorp/aws",
	  "change":{"actions":["create"],"before":null,"after":{"minimum_password_length":14},"after_unknown":{"password_reuse_prevention":true}}}],
	"configuration":{"root_module":{"resources":[
	 {"address":"aws_iam_account_password_policy.p","mode":"managed","type":"aws_iam_account_password_policy","name":"p","expressions":{"minimum_password_length":{"constant_value":8}}},
	 {"address":"aws_iam_account_password_policy.q","mode":"managed","type":"aws_iam_account_password_policy","name":"q","expressions":{"minimum_password_length":{"constant_value":14},"password_reuse_prevention":{"references":["var.reuse"]}}}]}}}`
	p, err := Decode(strings.NewReader(body), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	got := byAddr(Map(p, "ws", time.Unix(0, 0)))
	pr := got["aws_iam_account_password_policy.p"]
	if v, _ := get(&pr, "password_reuse_prevention"); v != float64(0) || !containsStr(pr.Derived, "password_reuse_prevention") {
		t.Errorf("not configured, known after apply: documented default 0 (derived), got %v", v)
	}
	q := got["aws_iam_account_password_policy.q"]
	if !containsStr(q.Unknown, "password_reuse_prevention") {
		t.Errorf("configured from an unknown variable: must stay UNKNOWN, got %v", q.Data)
	}
}
