package iampolicy

import "testing"

func TestGrants(t *testing.T) {
	doc, _ := Parse(`{"Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":"arn:aws:s3:::data/*"}]}`)
	if m, ok := Grants(doc, "s3:GetObject", "arn:aws:s3:::data/*"); !ok || m.State != "INFERRED" {
		t.Fatalf("wildcard action grant: %v %v", m, ok)
	}
	if _, ok := Grants(doc, "s3:PutObject", "arn:aws:s3:::data/*"); ok {
		t.Fatal("PutObject not granted")
	}
	denied, _ := Parse(`{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"},{"Effect":"Deny","Action":"s3:*","Resource":"arn:aws:s3:::data/*"}]}`)
	if _, ok := Grants(denied, "s3:GetObject", "arn:aws:s3:::data/*"); ok {
		t.Fatal("explicit deny suppresses the textual grant")
	}
	cond, _ := Parse(`{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"true"}}}]}`)
	if m, ok := Grants(cond, "s3:GetObject", "arn:aws:s3:::data/x"); !ok || m.State != "UNKNOWN" {
		t.Fatalf("conditional grant must be UNKNOWN: %v", m)
	}
}

func TestPublicBucketPolicy(t *testing.T) {
	pub, _ := Parse(`{"Statement":{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"}}`)
	if p, d := PublicBucketPolicy(pub); !p || !d {
		t.Fatal("principal * without condition is public")
	}
	c, _ := Parse(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"s3:GetObject","Resource":"*","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-1"}}}]}`)
	if _, d := PublicBucketPolicy(c); d {
		t.Fatal("conditioned public principal is not determinable")
	}
	priv, _ := Parse(`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"s3:GetObject","Resource":"*"}]}`)
	if p, d := PublicBucketPolicy(priv); p || !d {
		t.Fatal("account principal is not public")
	}
}

func TestParseURLEncodedAndGlobal(t *testing.T) {
	doc, err := Parse("%7B%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22*%22%2C%22Resource%22%3A%22*%22%7D%5D%7D")
	if err != nil || !GrantsGlobal(doc) {
		t.Fatalf("url-encoded admin policy: %v", err)
	}
}

func TestGlob(t *testing.T) {
	cases := []struct {
		p, s string
		ok   bool
	}{{"arn:aws:s3:::b/*", "arn:aws:s3:::b/x/y", true}, {"arn:aws:s3:::b", "arn:aws:s3:::b/x", false}, {"s3:?etObject", "s3:GetObject", true}, {"*", "", true}}
	for _, c := range cases {
		if globMatch(c.p, c.s) != c.ok {
			t.Errorf("%s ~ %s", c.p, c.s)
		}
	}
}
