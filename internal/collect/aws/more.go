package aws

// Coverage extension (ADR-0011): KMS, Lambda, DynamoDB, SQS, SNS, ELBv2, ECR,
// EKS, GuardDuty, Config, CloudFront, EC2 account settings and IAM account
// settings and users. Every call is a read of configuration metadata; none
// reads data (objects, items, messages, images, code, environment variables,
// key material, findings). docs/aws-coverage.md lists each call.

import (
	"context"
	"math"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/configservice"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/iampolicy"
)

// setPublic records policy_public from a resource policy text: "" means no
// policy (not public); a policy whose conditions are not modelled is UNKNOWN.
func setPublic(rec *domain.RawRecord, text string) {
	if strings.TrimSpace(text) == "" {
		rec.Data["policy_public"] = false
		return
	}
	doc, err := iampolicy.Parse(text)
	if err != nil {
		rec.FieldErrors = ensure(rec.FieldErrors)
		rec.FieldErrors["policy_public"] = "POLICY_PARSE_ERROR"
		return
	}
	public, ok := iampolicy.PublicPolicy(doc)
	if !ok {
		rec.Unknown = append(rec.Unknown, "policy_public")
		return
	}
	rec.Data["policy_public"] = public
}

func ensure(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// detail runs one per-resource call; a failure marks the fields and the
// coverage PARTIAL, and notFound codes are handled by onMissing.
func (r *run) detail(ctx context.Context, svc, region string, rec *domain.RawRecord, fields []string, fn func(context.Context) error, onMissing func(), notFound ...string) {
	err := r.call(ctx, svc, fn)
	if err == nil {
		return
	}
	if len(notFound) > 0 && isCode(err, notFound...) {
		onMissing()
		return
	}
	for _, f := range fields {
		fieldErr(rec, f, err)
	}
	r.cov.detailFailed(svc, region, err)
}

// ---- EC2 account settings ------------------------------------------------------

func (r *run) ec2Settings(ctx context.Context, region string) {
	const svc = "aws.ec2"
	rec := r.rec(region, "aws.ec2.account_settings", region, "ebs-defaults-"+region, "ec2:GetEbsEncryptionByDefault")
	r.detail(ctx, svc, region, &rec, []string{"ebs_encryption_by_default"}, func(c context.Context) error {
		out, err := r.c.Factory.EC2(region).GetEbsEncryptionByDefault(c, &ec2.GetEbsEncryptionByDefaultInput{})
		if err != nil {
			return err
		}
		if out.EbsEncryptionByDefault != nil {
			rec.Data["ebs_encryption_by_default"] = *out.EbsEncryptionByDefault
		}
		return nil
	}, nil)
	r.emit(ctx, rec)
}

// ---- KMS -------------------------------------------------------------------------

func (r *run) kms(ctx context.Context, region string) {
	const svc = "aws.kms"
	cl := r.c.Factory.KMS(region)
	p := kms.NewListKeysPaginator(cl, &kms.ListKeysInput{}, func(o *kms.ListKeysPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, k := range out.Keys {
				id := str(k.KeyId)
				rec := r.rec(region, "aws.kms.key", id, id, "kms:DescribeKey")
				rec.Data["key_id"] = id
				rec.Data["arn"] = str(k.KeyArn)
				rec.Unknown = append(rec.Unknown, "tags") // key tags are not collected
				symmetric := false
				r.detail(ctx, svc, region, &rec, []string{"key_manager", "key_spec", "key_state"}, func(c context.Context) error {
					d, err := cl.DescribeKey(c, &kms.DescribeKeyInput{KeyId: &id})
					if err != nil {
						return err
					}
					if m := d.KeyMetadata; m != nil {
						rec.Data["key_manager"] = string(m.KeyManager)
						rec.Data["key_spec"] = string(m.KeySpec)
						rec.Data["key_state"] = string(m.KeyState)
						symmetric = m.KeySpec == "SYMMETRIC_DEFAULT"
					}
					return nil
				}, nil)
				if symmetric {
					r.detail(ctx, svc, region, &rec, []string{"rotation_enabled"}, func(c context.Context) error {
						o, err := cl.GetKeyRotationStatus(c, &kms.GetKeyRotationStatusInput{KeyId: &id})
						if err != nil {
							return err
						}
						rec.Data["rotation_enabled"] = o.KeyRotationEnabled
						return nil
					}, nil)
				}
				name := "default"
				r.detail(ctx, svc, region, &rec, []string{"policy_public"}, func(c context.Context) error {
					o, err := cl.GetKeyPolicy(c, &kms.GetKeyPolicyInput{KeyId: &id, PolicyName: &name})
					if err != nil {
						return err
					}
					setPublic(&rec, str(o.Policy))
					return nil
				}, nil)
				r.emit(ctx, rec)
			}
			return len(out.Keys), nil
		})
	})
}

// ---- Lambda ----------------------------------------------------------------------

func (r *run) lambda(ctx context.Context, region string) {
	const svc = "aws.lambda"
	cl := r.c.Factory.Lambda(region)
	p := lambda.NewListFunctionsPaginator(cl, &lambda.ListFunctionsInput{}, func(o *lambda.ListFunctionsPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, fn := range out.Functions {
				name := str(fn.FunctionName)
				rec := r.rec(region, "aws.lambda.function", name, name, "lambda:ListFunctions")
				rec.Data["function_name"] = name
				rec.Data["arn"] = str(fn.FunctionArn)
				rec.Data["runtime"] = string(fn.Runtime)
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"policy_public"}, func(c context.Context) error {
					o, err := cl.GetPolicy(c, &lambda.GetPolicyInput{FunctionName: &name})
					if err != nil {
						return err
					}
					setPublic(&rec, str(o.Policy))
					return nil
				}, func() { rec.Data["policy_public"] = false }, "ResourceNotFoundException")
				r.detail(ctx, svc, region, &rec, []string{"url_auth_type"}, func(c context.Context) error {
					o, err := cl.GetFunctionUrlConfig(c, &lambda.GetFunctionUrlConfigInput{FunctionName: &name})
					if err != nil {
						return err
					}
					rec.Data["url_auth_type"] = string(o.AuthType)
					return nil
				}, func() { rec.Data["url_auth_type"] = "NO_URL" }, "ResourceNotFoundException")
				r.emit(ctx, rec)
			}
			return len(out.Functions), nil
		})
	})
}

// ---- DynamoDB --------------------------------------------------------------------

func (r *run) dynamodb(ctx context.Context, region string) {
	const svc = "aws.dynamodb"
	cl := r.c.Factory.DynamoDB(region)
	p := dynamodb.NewListTablesPaginator(cl, &dynamodb.ListTablesInput{}, func(o *dynamodb.ListTablesPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, name := range out.TableNames {
				name := name
				rec := r.rec(region, "aws.dynamodb.table", name, name, "dynamodb:DescribeContinuousBackups")
				rec.Data["table_name"] = name
				rec.Data["arn"] = "arn:aws:dynamodb:" + region + ":" + r.scope.AccountID + ":table/" + name
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"point_in_time_recovery"}, func(c context.Context) error {
					o, err := cl.DescribeContinuousBackups(c, &dynamodb.DescribeContinuousBackupsInput{TableName: &name})
					if err != nil {
						return err
					}
					if d := o.ContinuousBackupsDescription; d != nil && d.PointInTimeRecoveryDescription != nil {
						rec.Data["point_in_time_recovery"] = d.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus == "ENABLED"
					}
					return nil
				}, nil)
				r.emit(ctx, rec)
			}
			return len(out.TableNames), nil
		})
	})
}

// ---- SQS / SNS -------------------------------------------------------------------

func (r *run) sqs(ctx context.Context, region string) {
	const svc = "aws.sqs"
	cl := r.c.Factory.SQS(region)
	p := sqs.NewListQueuesPaginator(cl, &sqs.ListQueuesInput{}, func(o *sqs.ListQueuesPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, url := range out.QueueUrls {
				url := url
				name := url[strings.LastIndex(url, "/")+1:]
				rec := r.rec(region, "aws.sqs.queue", name, name, "sqs:GetQueueAttributes")
				rec.Data["queue_name"] = name
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"arn", "policy_public", "sse_sqs_enabled", "kms_master_key_id"}, func(c context.Context) error {
					o, err := cl.GetQueueAttributes(c, &sqs.GetQueueAttributesInput{QueueUrl: &url, AttributeNames: []sqstypes.QueueAttributeName{
						"QueueArn", "Policy", "SqsManagedSseEnabled", "KmsMasterKeyId"}})
					if err != nil {
						return err
					}
					a := o.Attributes
					rec.Data["arn"] = a["QueueArn"]
					setPublic(&rec, a["Policy"])
					if v, ok := a["SqsManagedSseEnabled"]; ok {
						rec.Data["sse_sqs_enabled"] = strings.EqualFold(v, "true")
					} else {
						rec.Unknown = append(rec.Unknown, "sse_sqs_enabled")
					}
					rec.Data["kms_master_key_id"] = a["KmsMasterKeyId"]
					return nil
				}, nil)
				r.emit(ctx, rec)
			}
			return len(out.QueueUrls), nil
		})
	})
}

func (r *run) sns(ctx context.Context, region string) {
	const svc = "aws.sns"
	cl := r.c.Factory.SNS(region)
	p := sns.NewListTopicsPaginator(cl, &sns.ListTopicsInput{})
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, t := range out.Topics {
				arn := str(t.TopicArn)
				name := arn[strings.LastIndex(arn, ":")+1:]
				rec := r.rec(region, "aws.sns.topic", name, name, "sns:GetTopicAttributes")
				rec.Data["name"] = name
				rec.Data["arn"] = arn
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"policy_public", "kms_master_key_id"}, func(c context.Context) error {
					o, err := cl.GetTopicAttributes(c, &sns.GetTopicAttributesInput{TopicArn: &arn})
					if err != nil {
						return err
					}
					setPublic(&rec, o.Attributes["Policy"])
					rec.Data["kms_master_key_id"] = o.Attributes["KmsMasterKeyId"]
					return nil
				}, nil)
				r.emit(ctx, rec)
			}
			return len(out.Topics), nil
		})
	})
}

// ---- ELBv2 -----------------------------------------------------------------------

func (r *run) elbv2(ctx context.Context, region string) {
	const svc = "aws.elbv2"
	cl := r.c.Factory.ELBv2(region)
	p := elbv2.NewDescribeLoadBalancersPaginator(cl, &elbv2.DescribeLoadBalancersInput{}, func(o *elbv2.DescribeLoadBalancersPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, lb := range out.LoadBalancers {
				arn := str(lb.LoadBalancerArn)
				name := str(lb.LoadBalancerName)
				rec := r.rec(region, "aws.elbv2.load_balancer", name, name, "elasticloadbalancing:DescribeLoadBalancers")
				rec.Data["name"] = name
				rec.Data["arn"] = arn
				rec.Data["type"] = string(lb.Type)
				rec.Data["scheme"] = string(lb.Scheme)
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"drop_invalid_header_fields", "access_logs_enabled"}, func(c context.Context) error {
					o, err := cl.DescribeLoadBalancerAttributes(c, &elbv2.DescribeLoadBalancerAttributesInput{LoadBalancerArn: &arn})
					if err != nil {
						return err
					}
					rec.Data["access_logs_enabled"] = false
					if lb.Type == "application" {
						rec.Data["drop_invalid_header_fields"] = false
					}
					for _, a := range o.Attributes {
						switch str(a.Key) {
						case "access_logs.s3.enabled":
							rec.Data["access_logs_enabled"] = str(a.Value) == "true"
						case "routing.http.drop_invalid_header_fields.enabled":
							rec.Data["drop_invalid_header_fields"] = str(a.Value) == "true"
						}
					}
					return nil
				}, nil)
				listeners := []any{}
				lp := elbv2.NewDescribeListenersPaginator(cl, &elbv2.DescribeListenersInput{LoadBalancerArn: &arn})
				if err := r.pages(ctx, svc, region, lp.HasMorePages, func(c context.Context) (int, error) {
					o, err := lp.NextPage(c)
					if err != nil {
						return 0, err
					}
					for _, l := range o.Listeners {
						port := 0
						if l.Port != nil {
							port = int(*l.Port)
						}
						redirect := false
						for _, a := range l.DefaultActions {
							if a.Type == "redirect" && a.RedirectConfig != nil && strings.EqualFold(str(a.RedirectConfig.Protocol), "HTTPS") {
								redirect = true
							}
						}
						listeners = append(listeners, map[string]any{"protocol": string(l.Protocol), "port": port, "redirects_to_https": redirect})
					}
					return 0, nil
				}); err != nil {
					fieldErr(&rec, "listeners", err)
					r.cov.detailFailed(svc, region, err)
				} else {
					rec.Data["listeners"] = listeners
				}
				r.emit(ctx, rec)
			}
			return len(out.LoadBalancers), nil
		})
	})
}

// ---- ECR / EKS -------------------------------------------------------------------

func (r *run) ecr(ctx context.Context, region string) {
	const svc = "aws.ecr"
	cl := r.c.Factory.ECR(region)
	p := ecr.NewDescribeRepositoriesPaginator(cl, &ecr.DescribeRepositoriesInput{}, func(o *ecr.DescribeRepositoriesPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, repo := range out.Repositories {
				name := str(repo.RepositoryName)
				rec := r.rec(region, "aws.ecr.repository", name, name, "ecr:DescribeRepositories")
				rec.Data["name"] = name
				rec.Data["arn"] = str(repo.RepositoryArn)
				rec.Data["image_tag_mutability"] = string(repo.ImageTagMutability)
				if repo.ImageScanningConfiguration != nil {
					rec.Data["scan_on_push"] = repo.ImageScanningConfiguration.ScanOnPush
				}
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, region, &rec, []string{"policy_public"}, func(c context.Context) error {
					o, err := cl.GetRepositoryPolicy(c, &ecr.GetRepositoryPolicyInput{RepositoryName: &name})
					if err != nil {
						return err
					}
					setPublic(&rec, str(o.PolicyText))
					return nil
				}, func() { rec.Data["policy_public"] = false }, "RepositoryPolicyNotFoundException")
				r.emit(ctx, rec)
			}
			return len(out.Repositories), nil
		})
	})
}

func (r *run) eks(ctx context.Context, region string) {
	const svc = "aws.eks"
	cl := r.c.Factory.EKS(region)
	p := eks.NewListClustersPaginator(cl, &eks.ListClustersInput{}, func(o *eks.ListClustersPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, region, func(ctx context.Context) error {
		return r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, name := range out.Clusters {
				name := name
				rec := r.rec(region, "aws.eks.cluster", name, name, "eks:DescribeCluster")
				rec.Data["name"] = name
				r.detail(ctx, svc, region, &rec, []string{"arn", "endpoint_public_access", "public_access_cidrs", "secrets_encryption", "enabled_log_types", "tags"}, func(c context.Context) error {
					o, err := cl.DescribeCluster(c, &eks.DescribeClusterInput{Name: &name})
					if err != nil {
						return err
					}
					cl := o.Cluster
					if cl == nil {
						return nil
					}
					rec.Data["arn"] = str(cl.Arn)
					if v := cl.ResourcesVpcConfig; v != nil {
						rec.Data["endpoint_public_access"] = v.EndpointPublicAccess
						cidrs := []any{}
						for _, x := range v.PublicAccessCidrs {
							cidrs = append(cidrs, x)
						}
						rec.Data["public_access_cidrs"] = cidrs
					}
					// EKS encrypts all Kubernetes API data by default with an AWS-owned
					// key; secrets_encryption records whether a customer-managed KMS key
					// is configured (CIS EKS 5.3.1).
					cmk := false
					for _, e := range cl.EncryptionConfig {
						if e.Provider != nil && str(e.Provider.KeyArn) != "" {
							cmk = true
						}
					}
					rec.Data["secrets_encryption"] = cmk
					logs := []any{}
					if cl.Logging != nil {
						for _, ls := range cl.Logging.ClusterLogging {
							if ls.Enabled != nil && *ls.Enabled {
								for _, t := range ls.Types {
									logs = append(logs, string(t))
								}
							}
						}
					}
					rec.Data["enabled_log_types"] = logs
					tags := map[string]any{}
					for k, v := range cl.Tags {
						tags[k] = v
					}
					rec.Data["tags"] = tags
					return nil
				}, nil)
				r.emit(ctx, rec)
			}
			return len(out.Clusters), nil
		})
	})
}

// ---- GuardDuty / Config (one status record per region) ---------------------------

func (r *run) guardduty(ctx context.Context, region string) {
	const svc = "aws.guardduty"
	cl := r.c.Factory.GuardDuty(region)
	rec := r.rec(region, "aws.guardduty.region_status", region, "guardduty-"+region, "guardduty:ListDetectors")
	enabled, count := false, 0
	p := guardduty.NewListDetectorsPaginator(cl, &guardduty.ListDetectorsInput{})
	err := r.pages(ctx, svc, region, p.HasMorePages, func(c context.Context) (int, error) {
		out, err := p.NextPage(c)
		if err != nil {
			return 0, err
		}
		for _, id := range out.DetectorIds {
			id := id
			count++
			if err := r.call(ctx, svc, func(c context.Context) error {
				d, err := cl.GetDetector(c, &guardduty.GetDetectorInput{DetectorId: &id})
				if err != nil {
					return err
				}
				enabled = enabled || d.Status == "ENABLED"
				return nil
			}); err != nil {
				return 0, err
			}
		}
		return len(out.DetectorIds), nil
	})
	if err != nil {
		r.cov.listFailed(svc, region, err)
		fieldErr(&rec, "enabled", err)
	} else {
		rec.Data["enabled"] = enabled
		rec.Data["detector_count"] = count
	}
	r.emit(ctx, rec)
}

func (r *run) config(ctx context.Context, region string) {
	const svc = "aws.config"
	cl := r.c.Factory.Config(region)
	rec := r.rec(region, "aws.config.region_status", region, "config-"+region, "config:DescribeConfigurationRecorderStatus")
	err := r.call(ctx, svc, func(c context.Context) error {
		recs, err := cl.DescribeConfigurationRecorders(c, &configservice.DescribeConfigurationRecordersInput{})
		if err != nil {
			return err
		}
		st, err := cl.DescribeConfigurationRecorderStatus(c, &configservice.DescribeConfigurationRecorderStatusInput{})
		if err != nil {
			return err
		}
		all := false
		for _, x := range recs.ConfigurationRecorders {
			if x.RecordingGroup != nil && x.RecordingGroup.AllSupported {
				all = true
			}
		}
		recording := false
		for _, x := range st.ConfigurationRecordersStatus {
			recording = recording || x.Recording
		}
		rec.Data["recording"] = recording
		rec.Data["all_supported"] = all
		return nil
	})
	if err != nil {
		r.cov.listFailed(svc, region, err)
		fieldErr(&rec, "recording", err)
		fieldErr(&rec, "all_supported", err)
	} else {
		r.cov.page(svc, region, 1)
	}
	r.emit(ctx, rec)
}

// ---- CloudFront (global) ----------------------------------------------------------

func (r *run) cloudfront(ctx context.Context) {
	const svc = "aws.cloudfront"
	p := cloudfront.NewListDistributionsPaginator(r.c.Factory.CloudFront(), &cloudfront.ListDistributionsInput{})
	r.list(ctx, svc, "global", func(ctx context.Context) error {
		return r.pages(ctx, svc, "global", p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			if out.DistributionList == nil {
				return 0, nil
			}
			for _, d := range out.DistributionList.Items {
				id := str(d.Id)
				rec := r.rec("global", "aws.cloudfront.distribution", id, id, "cloudfront:ListDistributions")
				rec.Data["id"] = id
				rec.Data["arn"] = str(d.ARN)
				pols := []any{}
				if d.DefaultCacheBehavior != nil {
					pols = append(pols, string(d.DefaultCacheBehavior.ViewerProtocolPolicy))
				}
				if d.CacheBehaviors != nil {
					for _, b := range d.CacheBehaviors.Items {
						pols = append(pols, string(b.ViewerProtocolPolicy))
					}
				}
				rec.Data["viewer_protocol_policies"] = pols
				rec.Unknown = append(rec.Unknown, "tags")
				r.emit(ctx, rec)
			}
			return len(out.DistributionList.Items), nil
		})
	})
}

// ---- IAM account settings and users ---------------------------------------------

func (r *run) iamAccount(ctx context.Context) {
	const svc = "aws.iam"
	cl := r.c.Factory.IAM()
	pp := r.rec("global", "aws.iam.password_policy", "password-policy", "password-policy", "iam:GetAccountPasswordPolicy")
	r.detail(ctx, svc, "global", &pp, []string{"exists", "minimum_password_length", "password_reuse_prevention"}, func(c context.Context) error {
		o, err := cl.GetAccountPasswordPolicy(c, &iam.GetAccountPasswordPolicyInput{})
		if err != nil {
			return err
		}
		pp.Data["exists"] = true
		if pol := o.PasswordPolicy; pol != nil {
			pp.Data["minimum_password_length"] = int(i32(pol.MinimumPasswordLength))
			pp.Data["password_reuse_prevention"] = int(i32(pol.PasswordReusePrevention))
		}
		return nil
	}, func() {
		pp.Data["exists"] = false
		pp.Data["minimum_password_length"] = 0
		pp.Data["password_reuse_prevention"] = 0
	}, "NoSuchEntity")
	r.emit(ctx, pp)

	sum := r.rec("global", "aws.iam.account_summary", "account-summary", "account-summary", "iam:GetAccountSummary")
	r.detail(ctx, svc, "global", &sum, []string{"root_mfa_enabled", "root_access_keys_present"}, func(c context.Context) error {
		o, err := cl.GetAccountSummary(c, &iam.GetAccountSummaryInput{})
		if err != nil {
			return err
		}
		if v, ok := o.SummaryMap["AccountMFAEnabled"]; ok {
			sum.Data["root_mfa_enabled"] = v == 1
		}
		if v, ok := o.SummaryMap["AccountAccessKeysPresent"]; ok {
			sum.Data["root_access_keys_present"] = v == 1
		}
		return nil
	}, nil)
	r.emit(ctx, sum)

	p := iam.NewListUsersPaginator(cl, &iam.ListUsersInput{}, func(o *iam.ListUsersPaginatorOptions) { o.StopOnDuplicateToken = true })
	r.list(ctx, svc, "global", func(ctx context.Context) error {
		return r.pages(ctx, svc, "global", p.HasMorePages, func(c context.Context) (int, error) {
			out, err := p.NextPage(c)
			if err != nil {
				return 0, err
			}
			for _, u := range out.Users {
				name := str(u.UserName)
				rec := r.rec("global", "aws.iam.user", name, name, "iam:ListUsers")
				rec.Data["user_name"] = name
				rec.Data["arn"] = str(u.Arn)
				rec.Unknown = append(rec.Unknown, "tags")
				r.detail(ctx, svc, "global", &rec, []string{"console_access"}, func(c context.Context) error {
					if _, err := cl.GetLoginProfile(c, &iam.GetLoginProfileInput{UserName: &name}); err != nil {
						return err
					}
					rec.Data["console_access"] = true
					return nil
				}, func() { rec.Data["console_access"] = false }, "NoSuchEntity")
				mfa := 0
				mp := iam.NewListMFADevicesPaginator(cl, &iam.ListMFADevicesInput{UserName: &name})
				if err := r.pages(ctx, svc, "global", mp.HasMorePages, func(c context.Context) (int, error) {
					o, err := mp.NextPage(c)
					if err != nil {
						return 0, err
					}
					mfa += len(o.MFADevices)
					return 0, nil
				}); err != nil {
					fieldErr(&rec, "mfa_device_count", err)
					r.cov.detailFailed(svc, "global", err)
				} else {
					rec.Data["mfa_device_count"] = mfa
				}
				// Access key metadata only: status and age in days at observation.
				// The key id is not recorded.
				keys := []any{}
				now := r.c.Now().UTC()
				kp := iam.NewListAccessKeysPaginator(cl, &iam.ListAccessKeysInput{UserName: &name})
				if err := r.pages(ctx, svc, "global", kp.HasMorePages, func(c context.Context) (int, error) {
					o, err := kp.NextPage(c)
					if err != nil {
						return 0, err
					}
					for _, k := range o.AccessKeyMetadata {
						age := -1
						if k.CreateDate != nil {
							age = int(math.Floor(now.Sub(k.CreateDate.UTC()).Hours() / 24))
						}
						keys = append(keys, map[string]any{"status": string(k.Status), "age_days": age})
					}
					return 0, nil
				}); err != nil {
					fieldErr(&rec, "access_keys", err)
					r.cov.detailFailed(svc, "global", err)
				} else {
					rec.Data["access_keys"] = keys
				}
				r.emit(ctx, rec)
			}
			return len(out.Users), nil
		})
	})
}

func i32(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}
