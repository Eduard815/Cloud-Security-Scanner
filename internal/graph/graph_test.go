package graph

import (
	"testing"
	"time"

	"cloud-security-scanner/internal/domain"
)

func known(paths ...string) map[string]domain.FieldState {
	m := map[string]domain.FieldState{}
	for _, p := range paths {
		m[p] = domain.FieldKnown
	}
	return m
}

func find(g *Graph, from, to, kind string) (domain.Relation, bool) {
	for _, r := range g.Relations {
		if r.From == from && r.To == to && r.Kind == kind {
			return r, true
		}
	}
	return domain.Relation{}, false
}

func TestExposureRequiresPublicIPAndOpenIngress(t *testing.T) {
	sgOpen := domain.Resource{Key: "sg1", Type: "aws.ec2.security_group", FieldStates: known("ingress"),
		Attributes: map[string]any{"ingress": []any{map[string]any{"cidr_ipv4": []any{"0.0.0.0/0"}}}}}
	inst := func(key string, public any, st domain.FieldState) domain.Resource {
		fs := known("links.security_groups")
		fs["network.public_ip"] = st
		return domain.Resource{Key: key, Type: "aws.ec2.instance", FieldStates: fs,
			Attributes: map[string]any{"network": map[string]any{"public_ip": public}, "links": map[string]any{"security_groups": []string{"sg1"}}}}
	}
	g := Build("s", []domain.Resource{sgOpen, inst("a", true, domain.FieldKnown), inst("b", false, domain.FieldKnown), inst("c", nil, domain.FieldUnknown)}, nil, time.Unix(0, 0))
	if r, ok := find(g, ExternalKey, "a", RelExposedTo); !ok || r.State != domain.RelObserved {
		t.Error("public + open must be OBSERVED exposure")
	}
	if _, ok := find(g, ExternalKey, "b", RelExposedTo); ok {
		t.Error("no public ip: no exposure")
	}
	if r, ok := find(g, ExternalKey, "c", RelExposedTo); !ok || r.State != domain.RelUnknown {
		t.Error("unknown public ip + open ingress must be UNKNOWN exposure")
	}
}

func TestPolicyGrantsNeverObserved(t *testing.T) {
	role := domain.Resource{Key: "role", Type: "aws.iam.role", FieldStates: known("inline_policies"),
		Attributes: map[string]any{"inline_policies": []any{map[string]any{"name": "p", "document": map[string]any{
			"Statement": []any{map[string]any{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data/*"}}}}}}}
	bucket := domain.Resource{Key: "bucket", Type: "aws.s3.bucket", FieldStates: known("name"), Attributes: map[string]any{"name": "data"}}
	other := domain.Resource{Key: "other", Type: "aws.s3.bucket", FieldStates: known("name"), Attributes: map[string]any{"name": "other"}}
	g := Build("s", []domain.Resource{role, bucket, other}, nil, time.Unix(0, 0))
	r, ok := find(g, "role", "bucket", RelPolicyGrants)
	if !ok || r.State != domain.RelInferred {
		t.Fatalf("expected INFERRED grant, got %+v %v", r, ok)
	}
	if _, ok := find(g, "role", "other", RelPolicyGrants); ok {
		t.Fatal("grant on another bucket")
	}
}

func TestSubgraphLimit(t *testing.T) {
	var rs []domain.Resource
	for i := 0; i < 50; i++ {
		rs = append(rs, domain.Resource{Key: string(rune('a'+i%26)) + string(rune('a'+i/26)), Type: "aws.ec2.vpc"})
	}
	g := Build("s", rs, nil, time.Unix(0, 0))
	nodes, _, truncated := g.Subgraph("", 10)
	if len(nodes) != 10 || !truncated {
		t.Fatalf("want 10 nodes truncated, got %d %v", len(nodes), truncated)
	}
}
