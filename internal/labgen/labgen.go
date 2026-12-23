// Package labgen generates deterministic synthetic AWS collections (lab level
// L0) for performance benchmarks. The same seed and size always produce the
// same records. The data is fictitious and never describes a real account.
package labgen

import (
	"fmt"
	"math/rand/v2"
	"time"

	"cloud-security-scanner/internal/collect/fixture"
	"cloud-security-scanner/internal/domain"
)

const account = "111122223333"

// Generate returns an aws-collection with approximately n resources.
func Generate(n int, seed uint64) fixture.AWSFixture {
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // deterministic, seeded test-data generator by design
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	regions := []string{"eu-central-1", "eu-west-1"}
	key := func(region, typ, id string) string {
		if typ == "aws.iam.role" || typ == "aws.iam.policy" || typ == "aws.iam.instance_profile" {
			region = "global"
		}
		return domain.ResourceKey("aws", account, region, typ, id)
	}
	var recs []domain.RawRecord
	add := func(region, typ, id string, data map[string]any) {
		if typ == "aws.iam.role" || typ == "aws.iam.policy" || typ == "aws.iam.instance_profile" {
			region = "global"
		}
		recs = append(recs, domain.RawRecord{Provider: "aws", ScopeID: account, Region: region, Type: typ, NativeID: id, Name: id, Data: data,
			Collector: "synthetic", Operation: "generate", ObservedAt: at})
	}
	// Proportions: 20% buckets, 20% instances, 15% volumes, 10% security groups, 15% roles, 5% policies, 5% profiles, 10% network.
	nb, ni, nv, ns, nr, np := n*20/100, n*20/100, n*15/100, n*10/100, n*15/100, n*5/100
	nprof := max(1, n*5/100)
	nnet := max(2, n-nb-ni-nv-ns-nr-np-nprof)
	bools := func(p float64) bool { return r.Float64() < p }
	for i := 0; i < nb; i++ {
		region := regions[i%2]
		name := fmt.Sprintf("syn-bucket-%05d", i)
		tags := map[string]any{"owner": "team"}
		if bools(0.3) {
			tags["cspm:visibility"] = "private"
		}
		if bools(0.15) {
			tags["cspm:classification"] = "sensitive"
		}
		if bools(0.1) {
			tags["cspm:criticality"] = "critical"
		}
		pab := map[string]any{}
		for _, f := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
			pab[f] = bools(0.85)
		}
		add(region, "aws.s3.bucket", name, map[string]any{"name": name, "arn": "arn:aws:s3:::" + name, "public_access_block": pab,
			"policy_status": map[string]any{"is_public": bools(0.05)}, "versioning": map[string]any{"status": pick(r, "Enabled", "Suspended", "Disabled")},
			"encryption": map[string]any{"sse_algorithm": pick(r, "AES256", "aws:kms"), "source": "explicit"},
			"ownership":  map[string]any{"object_ownership": pick(r, "BucketOwnerEnforced", "BucketOwnerEnforced", "ObjectWriter")}, "tags": tags})
	}
	sgKeys := map[string][]string{}
	for i := 0; i < ns; i++ {
		region := regions[i%2]
		id := fmt.Sprintf("sg-%06d", i)
		cidr := "10.0.0.0/8"
		if bools(0.15) {
			cidr = "0.0.0.0/0"
		}
		add(region, "aws.ec2.security_group", id, map[string]any{"group_id": id, "group_name": id,
			"ingress": []any{map[string]any{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": []any{cidr}, "cidr_ipv6": []any{}, "source_security_group_ids": []any{}, "description": pick(r, "https", "")}},
			"egress":  []any{}, "tags": map[string]any{"owner": "net"}})
		sgKeys[region] = append(sgKeys[region], key(region, "aws.ec2.security_group", id))
	}
	for i := 0; i < nr; i++ {
		name := fmt.Sprintf("syn-role-%05d", i)
		doc := map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Action": "s3:GetObject", "Resource": fmt.Sprintf("arn:aws:s3:::syn-bucket-%05d/*", r.IntN(max(1, nb)))}}}
		trust := map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Principal": map[string]any{"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}}}
		if i > 0 && bools(0.1) {
			trust = map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Principal": map[string]any{"AWS": fmt.Sprintf("arn:aws:iam::%s:role/syn-role-%05d", account, r.IntN(i))}, "Action": "sts:AssumeRole"}}}
		}
		add("global", "aws.iam.role", name, map[string]any{"role_name": name, "arn": fmt.Sprintf("arn:aws:iam::%s:role/%s", account, name), "path": pick(r, "/", "/workload/"),
			"trust_policy": trust, "permissions_boundary_arn": "", "attached_policy_arns": []any{}, "links": map[string]any{"attached_policies": []any{}},
			"inline_policies": []any{map[string]any{"name": "p", "document": doc}}, "tags": map[string]any{"owner": "app"}})
	}
	for i := 0; i < np; i++ {
		arn := fmt.Sprintf("arn:aws:iam::%s:policy/syn-policy-%05d", account, i)
		action := "s3:ListBucket"
		if bools(0.05) {
			action = "*"
		}
		add("global", "aws.iam.policy", arn, map[string]any{"policy_name": fmt.Sprintf("syn-policy-%05d", i), "arn": arn, "aws_managed": false, "default_version_id": "v1",
			"document": map[string]any{"Statement": []any{map[string]any{"Effect": "Allow", "Action": action, "Resource": "*"}}}})
	}
	for i := 0; i < nprof; i++ {
		name := fmt.Sprintf("syn-profile-%05d", i)
		add("global", "aws.iam.instance_profile", name, map[string]any{"name": name, "links": map[string]any{"roles": []any{key("global", "aws.iam.role", fmt.Sprintf("syn-role-%05d", r.IntN(max(1, nr))))}}})
	}
	for i := 0; i < nnet; i++ {
		region := regions[i%2]
		id := fmt.Sprintf("subnet-%06d", i)
		add(region, "aws.ec2.subnet", id, map[string]any{"subnet_id": id, "map_public_ip_on_launch": bools(0.3), "tags": map[string]any{}})
	}
	for i := 0; i < ni; i++ {
		region := regions[i%2]
		id := fmt.Sprintf("i-%08d", i)
		sgs := sgKeys[region]
		links := map[string]any{"subnet": key(region, "aws.ec2.subnet", fmt.Sprintf("subnet-%06d", r.IntN(nnet))), "security_groups": []any{}}
		if len(sgs) > 0 {
			links["security_groups"] = []any{sgs[r.IntN(len(sgs))]}
		}
		links["instance_profile"] = key("global", "aws.iam.instance_profile", fmt.Sprintf("syn-profile-%05d", r.IntN(nprof)))
		add(region, "aws.ec2.instance", id, map[string]any{"instance_id": id, "state": "running", "network": map[string]any{"public_ip": bools(0.2)},
			"metadata_options": map[string]any{"http_tokens": pick(r, "required", "required", "optional"), "http_endpoint": "enabled"},
			"links":            links, "tags": map[string]any{"owner": "app"}})
	}
	for i := 0; i < nv; i++ {
		region := regions[i%2]
		id := fmt.Sprintf("vol-%08d", i)
		add(region, "aws.ec2.volume", id, map[string]any{"volume_id": id, "encrypted": bools(0.8), "links": map[string]any{"instances": []any{}}, "tags": map[string]any{}})
	}
	var cov domain.Coverage
	for _, c := range []string{"aws.s3", "aws.iam"} {
		cov = append(cov, domain.CoverageEntry{Collector: c, Region: "global", Status: domain.CoverageComplete, Pages: 1})
	}
	for _, region := range regions {
		cov = append(cov, domain.CoverageEntry{Collector: "aws.ec2", Region: region, Status: domain.CoverageComplete, Pages: 1},
			domain.CoverageEntry{Collector: "aws.s3", Region: region, Status: domain.CoverageComplete, Pages: 1})
	}
	return fixture.AWSFixture{SchemaVersion: "1", Kind: "aws-collection", Label: fmt.Sprintf("synthetic n=%d seed=%d", n, seed),
		AccountID: account, Regions: regions, RecordedAt: at, Records: recs, Coverage: cov}
}

func pick(r *rand.Rand, opts ...string) string { return opts[r.IntN(len(opts))] }
