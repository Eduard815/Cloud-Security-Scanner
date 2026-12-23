package aws

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/rds"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3control"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

// ---- S3 ----------------------------------------------------------------------

func (r *run) s3(ctx context.Context) {
	const svc = "aws.s3"
	// Account-level Block Public Access.
	acct := r.rec("global", "aws.s3.account_public_access_block", r.scope.AccountID, "account", "s3control:GetPublicAccessBlock")
	err := r.call(ctx, svc, func(c context.Context) error {
		out, err := r.c.Factory.S3Control().GetPublicAccessBlock(c, &s3control.GetPublicAccessBlockInput{AccountId: &r.scope.AccountID})
		if err != nil {
			return err
		}
		if cfg := out.PublicAccessBlockConfiguration; cfg != nil {
			acct.Data["block_public_acls"] = cfg.BlockPublicAcls != nil && *cfg.BlockPublicAcls
			acct.Data["ignore_public_acls"] = cfg.IgnorePublicAcls != nil && *cfg.IgnorePublicAcls
			acct.Data["block_public_policy"] = cfg.BlockPublicPolicy != nil && *cfg.BlockPublicPolicy
			acct.Data["restrict_public_buckets"] = cfg.RestrictPublicBuckets != nil && *cfg.RestrictPublicBuckets
		}
		return nil
	})
	switch {
	case err == nil:
	case isCode(err, "NoSuchPublicAccessBlockConfiguration"):
		for _, f := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
			acct.Data[f] = false // not configured: observed as disabled
		}
	default:
		for _, f := range []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"} {
			fieldErr(&acct, f, err)
		}
		r.cov.detailFailed(svc, "global", err)
	}
	r.emit(ctx, acct)

	// Buckets (listing is global; details use the bucket's region).
	type bucket struct{ name, region string }
	var buckets []bucket
	p := s3.NewListBucketsPaginator(r.c.Factory.S3(r.scope.Regions[0]), &s3.ListBucketsInput{})
	err = r.pages(ctx, svc, "global", p.HasMorePages, func(c context.Context) (int, error) {
		out, err := p.NextPage(c)
		if err != nil {
			return 0, err
		}
		for _, b := range out.Buckets {
			buckets = append(buckets, bucket{str(b.Name), str(b.BucketRegion)})
		}
		return len(out.Buckets), nil
	})
	if err != nil {
		r.cov.listFailed(svc, "global", err)
		return
	}
	// ListBuckets reports BucketRegion; when it does not, the region is asked for
	// (s3:GetBucketLocation). A bucket whose region stays unknown is not read and
	// makes the coverage PARTIAL: it may be in scope.
	outOfScope, unresolved := 0, 0
	for i := range buckets {
		if buckets[i].region != "" {
			continue
		}
		name := buckets[i].name
		err := r.call(ctx, svc, func(c context.Context) error {
			out, err := r.c.Factory.S3(r.scope.Regions[0]).GetBucketLocation(c, &s3.GetBucketLocationInput{Bucket: &name})
			if err != nil {
				return err
			}
			buckets[i].region = bucketRegion(string(out.LocationConstraint))
			return nil
		})
		if err != nil {
			unresolved++
			r.cov.detailFailed(svc, "global", err)
		}
	}
	var wg sync.WaitGroup
	for _, b := range buckets {
		if b.region == "" {
			continue
		}
		if !contains(r.scope.Regions, b.region) {
			outOfScope++
			continue
		}
		b := b
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.bucket(ctx, b.name, b.region)
		}()
	}
	wg.Wait()
	switch {
	case unresolved > 0:
		r.cov.note(svc, "global", fmt.Sprintf("%d buckets with an unknown region were not read (they may be in scope)", unresolved))
	case outOfScope > 0:
		r.cov.note(svc, "global", "buckets outside the allowed regions were not read")
	}
}

// bucketRegion maps a GetBucketLocation constraint to a region: empty means
// us-east-1 and the legacy "EU" means eu-west-1.
func bucketRegion(constraint string) string {
	switch constraint {
	case "":
		return "us-east-1"
	case "EU":
		return "eu-west-1"
	}
	return constraint
}

func (r *run) bucket(ctx context.Context, name, region string) {
	const svc = "aws.s3"
	cl := r.c.Factory.S3(region)
	rec := r.rec(region, "aws.s3.bucket", name, name, "s3:GetBucket*")
	d := rec.Data
	d["name"] = name
	d["arn"] = "arn:aws:s3:::" + name
	fail := func(paths []string, err error) {
		for _, p := range paths {
			fieldErr(&rec, p, err)
		}
		r.cov.detailFailed(svc, region, err)
	}
	pab := []string{"public_access_block.block_public_acls", "public_access_block.ignore_public_acls", "public_access_block.block_public_policy", "public_access_block.restrict_public_buckets"}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetPublicAccessBlock(c, &s3.GetPublicAccessBlockInput{Bucket: &name})
		if err != nil {
			return err
		}
		cfg := out.PublicAccessBlockConfiguration
		setPath(d, pab[0], cfg != nil && cfg.BlockPublicAcls != nil && *cfg.BlockPublicAcls)
		setPath(d, pab[1], cfg != nil && cfg.IgnorePublicAcls != nil && *cfg.IgnorePublicAcls)
		setPath(d, pab[2], cfg != nil && cfg.BlockPublicPolicy != nil && *cfg.BlockPublicPolicy)
		setPath(d, pab[3], cfg != nil && cfg.RestrictPublicBuckets != nil && *cfg.RestrictPublicBuckets)
		return nil
	}); err != nil {
		if isCode(err, "NoSuchPublicAccessBlockConfiguration") {
			for _, p := range pab {
				setPath(d, p, false)
			}
		} else {
			fail(pab, err)
		}
	}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketPolicyStatus(c, &s3.GetBucketPolicyStatusInput{Bucket: &name})
		if err != nil {
			return err
		}
		setPath(d, "policy_status.is_public", out.PolicyStatus != nil && out.PolicyStatus.IsPublic != nil && *out.PolicyStatus.IsPublic)
		return nil
	}); err != nil {
		if isCode(err, "NoSuchBucketPolicy") {
			setPath(d, "policy_status.is_public", false)
		} else {
			fail([]string{"policy_status.is_public"}, err)
		}
	}
	// The policy document is configuration (who may do what), read by the IAM
	// evaluator; object contents are never read.
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketPolicy(c, &s3.GetBucketPolicyInput{Bucket: &name})
		if err != nil {
			return err
		}
		doc, err := iampolicy.Parse(str(out.Policy))
		if err != nil {
			return err
		}
		setPath(d, "policy", doc)
		return nil
	}); err != nil {
		if isCode(err, "NoSuchBucketPolicy") {
			setPath(d, "policy", map[string]any{})
		} else {
			fail([]string{"policy"}, err)
		}
	}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketVersioning(c, &s3.GetBucketVersioningInput{Bucket: &name})
		if err != nil {
			return err
		}
		status := string(out.Status)
		if status == "" {
			status = "Disabled" // never enabled
		}
		setPath(d, "versioning.status", status)
		return nil
	}); err != nil {
		fail([]string{"versioning.status"}, err)
	}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketEncryption(c, &s3.GetBucketEncryptionInput{Bucket: &name})
		if err != nil {
			return err
		}
		alg := ""
		if out.ServerSideEncryptionConfiguration != nil {
			for _, rule := range out.ServerSideEncryptionConfiguration.Rules {
				if rule.ApplyServerSideEncryptionByDefault != nil {
					alg = string(rule.ApplyServerSideEncryptionByDefault.SSEAlgorithm)
					break
				}
			}
		}
		if alg == "" {
			return nil // field stays absent -> UNKNOWN
		}
		setPath(d, "encryption.sse_algorithm", alg)
		if alg == "AES256" {
			setPath(d, "encryption.source", "aws_default")
		} else {
			setPath(d, "encryption.source", "explicit")
		}
		return nil
	}); err != nil {
		if isCode(err, "ServerSideEncryptionConfigurationNotFoundError") {
			// Every bucket has SSE-S3 as its base encryption (AWS, since 2023-01-05):
			// the documented default, recorded as derived (MEDIUM confidence), not read.
			setPath(d, "encryption.sse_algorithm", "AES256")
			setPath(d, "encryption.source", "aws_default")
			rec.Derived = append(rec.Derived, "encryption.sse_algorithm", "encryption.source")
		} else {
			fail([]string{"encryption.sse_algorithm", "encryption.source"}, err)
		}
	}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketOwnershipControls(c, &s3.GetBucketOwnershipControlsInput{Bucket: &name})
		if err != nil {
			return err
		}
		if out.OwnershipControls != nil && len(out.OwnershipControls.Rules) > 0 {
			setPath(d, "ownership.object_ownership", string(out.OwnershipControls.Rules[0].ObjectOwnership))
		}
		return nil
	}); err != nil {
		if isCode(err, "OwnershipControlsNotFoundError") {
			setPath(d, "ownership.object_ownership", "NOT_CONFIGURED")
		} else {
			fail([]string{"ownership.object_ownership"}, err)
		}
	}
	if err := r.call(ctx, svc, func(c context.Context) error {
		out, err := cl.GetBucketTagging(c, &s3.GetBucketTaggingInput{Bucket: &name})
		if err != nil {
			return err
		}
		tags := map[string]any{}
		for _, t := range out.TagSet {
			tags[str(t.Key)] = str(t.Value)
		}
		d["tags"] = tags
		return nil
	}); err != nil {
		if isCode(err, "NoSuchTagSet") {
			d["tags"] = map[string]any{}
		} else {
			fail([]string{"tags"}, err)
		}
	}
	r.emit(ctx, rec)
}

// ---- IAM (global) --------------------------------------------------------------

func (r *run) iam(ctx context.Context) {
	const svc = "aws.iam"
	cl := r.c.Factory.IAM()
	g := func(typ, id string) string { return r.key("global", typ, id) }

	var roles []iamtypes.Role
	p := iam.NewListRolesPaginator(cl, &iam.ListRolesInput{}, func(o *iam.ListRolesPaginatorOptions) { o.StopOnDuplicateToken = true })
	if err := r.pages(ctx, svc, "global", p.HasMorePages, func(c context.Context) (int, error) {
		out, err := p.NextPage(c)
		if err != nil {
			return 0, err
		}
		roles = append(roles, out.Roles...)
		return len(out.Roles), nil
	}); err != nil {
		r.cov.listFailed(svc, "global", err)
	}
	for _, role := range roles {
		name := str(role.RoleName)
		rec := r.rec("global", "aws.iam.role", name, name, "iam:GetRole")
		d := rec.Data
		d["role_name"] = name
		d["arn"] = str(role.Arn)
		d["path"] = str(role.Path)
		if doc, err := iampolicy.Parse(str(role.AssumeRolePolicyDocument)); err == nil {
			d["trust_policy"] = doc
		} else {
			rec.FieldErrors = map[string]string{"trust_policy": "POLICY_PARSE_ERROR"}
		}
		// GetRole: tags and permissions boundary (not returned by ListRoles).
		if err := r.call(ctx, svc, func(c context.Context) error {
			out, err := cl.GetRole(c, &iam.GetRoleInput{RoleName: role.RoleName})
			if err != nil {
				return err
			}
			b := ""
			if out.Role != nil && out.Role.PermissionsBoundary != nil {
				b = str(out.Role.PermissionsBoundary.PermissionsBoundaryArn)
			}
			d["permissions_boundary_arn"] = b
			tags := map[string]any{}
			if out.Role != nil {
				for _, t := range out.Role.Tags {
					tags[str(t.Key)] = str(t.Value)
				}
			}
			d["tags"] = tags
			return nil
		}); err != nil {
			fieldErr(&rec, "permissions_boundary_arn", err)
			fieldErr(&rec, "tags", err)
			r.cov.detailFailed(svc, "global", err)
		}
		// Attached managed policies.
		arns, links := []any{}, []any{}
		ap := iam.NewListAttachedRolePoliciesPaginator(cl, &iam.ListAttachedRolePoliciesInput{RoleName: role.RoleName}, func(o *iam.ListAttachedRolePoliciesPaginatorOptions) { o.StopOnDuplicateToken = true })
		if err := r.drain(ctx, svc, ap.HasMorePages, func(c context.Context) error {
			out, err := ap.NextPage(c)
			if err != nil {
				return err
			}
			for _, a := range out.AttachedPolicies {
				arn := str(a.PolicyArn)
				arns = append(arns, arn)
				if !strings.Contains(arn, ":aws:policy/") {
					links = append(links, g("aws.iam.policy", arn))
				}
			}
			return nil
		}); err != nil {
			fieldErr(&rec, "attached_policy_arns", err)
			fieldErr(&rec, "links.attached_policies", err)
			r.cov.detailFailed(svc, "global", err)
		} else {
			d["attached_policy_arns"] = arns
			setPath(d, "links.attached_policies", links)
		}
		// Inline policies.
		inline := []any{}
		var names []string
		lp := iam.NewListRolePoliciesPaginator(cl, &iam.ListRolePoliciesInput{RoleName: role.RoleName}, func(o *iam.ListRolePoliciesPaginatorOptions) { o.StopOnDuplicateToken = true })
		inlineErr := r.drain(ctx, svc, lp.HasMorePages, func(c context.Context) error {
			out, err := lp.NextPage(c)
			if err != nil {
				return err
			}
			names = append(names, out.PolicyNames...)
			return nil
		})
		for _, pn := range names {
			if inlineErr != nil {
				break
			}
			pn := pn
			inlineErr = r.call(ctx, svc, func(c context.Context) error {
				out, err := cl.GetRolePolicy(c, &iam.GetRolePolicyInput{RoleName: role.RoleName, PolicyName: &pn})
				if err != nil {
					return err
				}
				doc, err := iampolicy.Parse(str(out.PolicyDocument))
				if err != nil {
					return err
				}
				inline = append(inline, map[string]any{"name": pn, "document": doc})
				return nil
			})
		}
		if inlineErr != nil {
			fieldErr(&rec, "inline_policies", inlineErr)
			r.cov.detailFailed(svc, "global", inlineErr)
		} else {
			d["inline_policies"] = inline
		}
		r.emit(ctx, rec)
	}

	// Customer-managed policies and their default version.
	pp := iam.NewListPoliciesPaginator(cl, &iam.ListPoliciesInput{Scope: iamtypes.PolicyScopeTypeLocal}, func(o *iam.ListPoliciesPaginatorOptions) { o.StopOnDuplicateToken = true })
	var pols []iamtypes.Policy
	if err := r.drain(ctx, svc, pp.HasMorePages, func(c context.Context) error {
		out, err := pp.NextPage(c)
		if err != nil {
			return err
		}
		pols = append(pols, out.Policies...)
		return nil
	}); err != nil {
		r.cov.detailFailed(svc, "global", err)
	}
	for _, pol := range pols {
		arn := str(pol.Arn)
		rec := r.rec("global", "aws.iam.policy", arn, str(pol.PolicyName), "iam:GetPolicyVersion")
		rec.Data["policy_name"] = str(pol.PolicyName)
		rec.Data["arn"] = arn
		rec.Data["aws_managed"] = false
		rec.Data["default_version_id"] = str(pol.DefaultVersionId)
		if err := r.call(ctx, svc, func(c context.Context) error {
			out, err := cl.GetPolicyVersion(c, &iam.GetPolicyVersionInput{PolicyArn: pol.Arn, VersionId: pol.DefaultVersionId})
			if err != nil {
				return err
			}
			if out.PolicyVersion == nil {
				return nil
			}
			doc, err := iampolicy.Parse(str(out.PolicyVersion.Document))
			if err != nil {
				return err
			}
			rec.Data["document"] = doc
			return nil
		}); err != nil {
			fieldErr(&rec, "document", err)
			r.cov.detailFailed(svc, "global", err)
		}
		r.emit(ctx, rec)
	}

	// Instance profiles.
	ip := iam.NewListInstanceProfilesPaginator(cl, &iam.ListInstanceProfilesInput{}, func(o *iam.ListInstanceProfilesPaginatorOptions) { o.StopOnDuplicateToken = true })
	if err := r.drain(ctx, svc, ip.HasMorePages, func(c context.Context) error {
		out, err := ip.NextPage(c)
		if err != nil {
			return err
		}
		for _, prof := range out.InstanceProfiles {
			name := str(prof.InstanceProfileName)
			rec := r.rec("global", "aws.iam.instance_profile", name, name, "iam:ListInstanceProfiles")
			rec.Data["name"] = name
			rec.Data["arn"] = str(prof.Arn)
			roles := []any{}
			for _, ro := range prof.Roles {
				roles = append(roles, g("aws.iam.role", str(ro.RoleName)))
			}
			setPath(rec.Data, "links.roles", roles)
			r.emit(ctx, rec)
		}
		return nil
	}); err != nil {
		r.cov.detailFailed(svc, "global", err)
	}
}

// drain runs a paginator whose pages are not counted as inventory pages.
func (r *run) drain(ctx context.Context, svc string, more func() bool, next func(context.Context) error) error {
	n := 0
	for more() {
		n++
		if n > r.c.MaxPages {
			return errTooManyPages
		}
		if err := r.call(ctx, svc, next); err != nil {
			return err
		}
	}
	return nil
}

// ---- RDS / CloudTrail (regional) --------------------------------------------------

func (r *run) rds(ctx context.Context, region string) {
	const svc = "aws.rds"
	p := rds.NewDescribeDBInstancesPaginator(r.c.Factory.RDS(region), &rds.DescribeDBInstancesInput{}, func(o *rds.DescribeDBInstancesPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, db := range out.DBInstances {
				id := str(db.DBInstanceIdentifier)
				rec := r.rec(region, "aws.rds.instance", id, id, "rds:DescribeDBInstances")
				d := rec.Data
				d["identifier"] = id
				d["arn"] = str(db.DBInstanceArn)
				d["engine"] = str(db.Engine)
				if db.PubliclyAccessible != nil {
					d["publicly_accessible"] = *db.PubliclyAccessible
				}
				if db.StorageEncrypted != nil {
					d["storage_encrypted"] = *db.StorageEncrypted
				}
				if db.BackupRetentionPeriod != nil {
					d["backup_retention_period"] = int(*db.BackupRetentionPeriod)
				}
				if db.DeletionProtection != nil {
					d["deletion_protection"] = *db.DeletionProtection
				}
				sgs := []any{}
				for _, g := range db.VpcSecurityGroups {
					sgs = append(sgs, r.key(region, "aws.ec2.security_group", str(g.VpcSecurityGroupId)))
				}
				setPath(d, "links.security_groups", sgs)
				tags := map[string]any{}
				for _, t := range db.TagList {
					tags[str(t.Key)] = str(t.Value)
				}
				d["tags"] = tags
				r.emit(ctx, rec)
			}
			return len(out.DBInstances), nil
		})
	})
}

func (r *run) cloudtrail(ctx context.Context, region string) {
	const svc = "aws.cloudtrail"
	cl := r.c.Factory.CloudTrail(region)
	var trails []domain.RawRecord
	err := r.call(ctx, svc, func(c context.Context) error {
		f := false
		out, err := cl.DescribeTrails(c, &cloudtrail.DescribeTrailsInput{IncludeShadowTrails: &f})
		if err != nil {
			return err
		}
		for _, t := range out.TrailList {
			if str(t.HomeRegion) != region {
				continue
			}
			name := str(t.Name)
			rec := r.rec(region, "aws.cloudtrail.trail", name, name, "cloudtrail:DescribeTrails")
			rec.Data["name"] = name
			rec.Data["arn"] = str(t.TrailARN)
			rec.Data["home_region"] = str(t.HomeRegion)
			if t.IsMultiRegionTrail != nil {
				rec.Data["is_multi_region_trail"] = *t.IsMultiRegionTrail
			}
			if t.LogFileValidationEnabled != nil {
				rec.Data["log_file_validation_enabled"] = *t.LogFileValidationEnabled
			}
			trails = append(trails, rec)
		}
		return nil
	})
	if err != nil {
		r.cov.listFailed(svc, region, err)
		return
	}
	r.cov.page(svc, region, len(trails))
	for _, rec := range trails {
		rec := rec
		arn, _ := rec.Data["arn"].(string)
		if err := r.call(ctx, svc, func(c context.Context) error {
			out, err := cl.GetTrailStatus(c, &cloudtrail.GetTrailStatusInput{Name: &arn})
			if err != nil {
				return err
			}
			if out.IsLogging != nil {
				rec.Data["is_logging"] = *out.IsLogging
			}
			return nil
		}); err != nil {
			fieldErr(&rec, "is_logging", err)
			r.cov.detailFailed(svc, region, err)
		}
		rec.Unknown = append(rec.Unknown, "tags") // trail tags are not collected
		r.emit(ctx, rec)
	}
}
