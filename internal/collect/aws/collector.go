// Package aws is the read-only AWS collector. It verifies the caller identity
// against the declared account, collects only allow-listed configuration fields
// from an allow-listed set of regions with bounded concurrency, and records
// coverage per service and region. AccessDenied makes coverage PARTIAL/DENIED:
// it is never read as "absent" or "safe".
package aws

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// Services supported by the collector.
var Services = []string{"aws.s3", "aws.ec2", "aws.iam", "aws.rds", "aws.cloudtrail",
	"aws.kms", "aws.lambda", "aws.dynamodb", "aws.sqs", "aws.sns", "aws.elbv2", "aws.ecr", "aws.eks",
	"aws.guardduty", "aws.config", "aws.cloudfront"}

// regionalServices run per region, in this order.
var regionalServices = []struct {
	name string
	fn   func(*run, context.Context, string)
}{
	{"aws.ec2", (*run).ec2}, {"aws.ec2", (*run).ec2Settings}, {"aws.rds", (*run).rds}, {"aws.cloudtrail", (*run).cloudtrail},
	{"aws.kms", (*run).kms}, {"aws.lambda", (*run).lambda}, {"aws.dynamodb", (*run).dynamodb}, {"aws.sqs", (*run).sqs},
	{"aws.sns", (*run).sns}, {"aws.elbv2", (*run).elbv2}, {"aws.ecr", (*run).ecr}, {"aws.eks", (*run).eks},
	{"aws.guardduty", (*run).guardduty}, {"aws.config", (*run).config},
}

// Scope is what the operator authorized: one account, explicit regions and services.
type Scope struct {
	AccountID string   `json:"account_id"`
	Regions   []string `json:"regions"`
	Services  []string `json:"services"`
}

// Validate checks the scope shape (regions are validated against AllowedRegions by the API).
func (s Scope) Validate() error {
	if len(s.AccountID) != 12 || strings.Trim(s.AccountID, "0123456789") != "" {
		return redact.NewSafe("SCOPE_INVALID_ACCOUNT", "account_id must be 12 digits", false, nil)
	}
	if len(s.Regions) == 0 || len(s.Regions) > 32 {
		return redact.NewSafe("SCOPE_INVALID_REGIONS", "between 1 and 32 regions are required", false, nil)
	}
	for _, r := range s.Regions {
		if !AllowedRegions[r] {
			return redact.NewSafe("SCOPE_REGION_NOT_ALLOWED", "region not in the allow list: "+redact.Truncate(r, 32), false, nil)
		}
	}
	for _, svc := range s.Services {
		if !contains(Services, svc) {
			return redact.NewSafe("SCOPE_INVALID_SERVICE", "unsupported service: "+redact.Truncate(svc, 32), false, nil)
		}
	}
	return nil
}

// AllowedRegions is the static list of commercial regions the collector may call.
var AllowedRegions = map[string]bool{
	"us-east-1": true, "us-east-2": true, "us-west-1": true, "us-west-2": true, "ca-central-1": true,
	"eu-central-1": true, "eu-central-2": true, "eu-west-1": true, "eu-west-2": true, "eu-west-3": true,
	"eu-north-1": true, "eu-south-1": true, "eu-south-2": true, "ap-south-1": true, "ap-northeast-1": true,
	"ap-northeast-2": true, "ap-northeast-3": true, "ap-southeast-1": true, "ap-southeast-2": true, "sa-east-1": true,
}

// Sink receives bounded batches of records.
type Sink interface {
	Put(ctx context.Context, batch []domain.RawRecord) error
}

// SliceSink collects records in memory (CLI, tests).
type SliceSink struct {
	mu      sync.Mutex
	Records []domain.RawRecord
}

// Put appends a batch.
func (s *SliceSink) Put(_ context.Context, b []domain.RawRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Records = append(s.Records, b...)
	return nil
}

// Collector collects one account.
type Collector struct {
	Factory           Factory
	RegionConcurrency int
	ServiceCalls      int // concurrent calls per service
	CallTimeout       time.Duration
	BatchSize         int
	MaxPages          int
	Now               func() time.Time
}

// New returns a collector with SPEC defaults: 4 regions in parallel.
func New(f Factory) *Collector {
	return &Collector{Factory: f, RegionConcurrency: 4, ServiceCalls: 4, CallTimeout: 20 * time.Second, BatchSize: 100, MaxPages: 10000, Now: time.Now}
}

// ErrAccountMismatch is returned when credentials belong to another account.
var ErrAccountMismatch = redact.NewSafe("ACCOUNT_MISMATCH", "credentials belong to a different account than the declared scope", false, nil)

// VerifyIdentity calls sts:GetCallerIdentity and checks the account.
func (c *Collector) VerifyIdentity(ctx context.Context, account string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.CallTimeout)
	defer cancel()
	out, err := c.Factory.STS().GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", redact.NewSafe("IDENTITY_CHECK_FAILED", "sts:GetCallerIdentity failed: "+errorCode(err), retryable(err), err)
	}
	if out.Account == nil || *out.Account != account {
		return "", ErrAccountMismatch
	}
	arn := ""
	if out.Arn != nil {
		arn = *out.Arn
	}
	return arn, nil
}

// Collect runs every requested service (SPEC §4 contract). Coverage is always
// returned, even with an error, so partial results stay explainable.
func (c *Collector) Collect(ctx context.Context, scope Scope, sink Sink) (domain.Coverage, error) {
	if err := scope.Validate(); err != nil {
		return nil, err
	}
	if _, err := c.VerifyIdentity(ctx, scope.AccountID); err != nil {
		return nil, err
	}
	services := scope.Services
	if len(services) == 0 {
		services = Services
	}
	run := &run{c: c, scope: scope, sink: sink, cov: newCoverage(), sems: map[string]chan struct{}{}}
	for _, s := range Services {
		run.sems[s] = make(chan struct{}, max(1, c.ServiceCalls))
	}
	var wg sync.WaitGroup
	if contains(services, "aws.iam") {
		wg.Add(1)
		go func() { defer wg.Done(); run.iam(ctx) }()
	}
	if contains(services, "aws.iam") {
		wg.Add(1)
		go func() { defer wg.Done(); run.iamAccount(ctx) }()
	}
	if contains(services, "aws.s3") {
		wg.Add(1)
		go func() { defer wg.Done(); run.s3(ctx) }()
	}
	if contains(services, "aws.cloudfront") {
		wg.Add(1)
		go func() { defer wg.Done(); run.cloudfront(ctx) }()
	}
	regionSem := make(chan struct{}, max(1, c.RegionConcurrency))
	for _, region := range scope.Regions {
		region := region
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case regionSem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-regionSem }()
			for _, s := range regionalServices {
				if contains(services, s.name) {
					s.fn(run, ctx, region)
				}
			}
		}()
	}
	wg.Wait()
	run.flush(ctx)
	cov := run.cov.list()
	if err := ctx.Err(); err != nil {
		return cov, err
	}
	if run.sinkErr != nil {
		return cov, run.sinkErr
	}
	return cov, nil
}

type run struct {
	c       *Collector
	scope   Scope
	sink    Sink
	cov     *coverage
	sems    map[string]chan struct{}
	mu      sync.Mutex
	batch   []domain.RawRecord
	sinkErr error
}

func (r *run) emit(ctx context.Context, rec domain.RawRecord) {
	rec.Provider = "aws"
	rec.ScopeID = r.scope.AccountID
	rec.ObservedAt = r.c.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.batch = append(r.batch, rec)
	if len(r.batch) >= r.c.BatchSize {
		r.putLocked(ctx)
	}
}

func (r *run) flush(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.putLocked(ctx)
}

func (r *run) putLocked(ctx context.Context) {
	if len(r.batch) == 0 {
		return
	}
	if err := r.sink.Put(ctx, r.batch); err != nil && r.sinkErr == nil {
		r.sinkErr = err
	}
	r.batch = nil
}

// call runs fn under the service semaphore and a per-call deadline.
func (r *run) call(ctx context.Context, service string, fn func(context.Context) error) error {
	sem := r.sems[service]
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-sem }()
	cctx, cancel := context.WithTimeout(ctx, r.c.CallTimeout)
	defer cancel()
	return fn(cctx)
}

func (r *run) key(region, typ, id string) string {
	return domain.ResourceKey("aws", r.scope.AccountID, region, typ, id)
}

// ---- error classification ---------------------------------------------------

var deniedCodes = map[string]bool{
	"AccessDenied": true, "AccessDeniedException": true, "UnauthorizedOperation": true,
	"AuthorizationError": true, "UnauthorizedAccess": true, "AllAccessDisabled": true,
}

func errorCode(err error) string {
	var ae smithy.APIError
	if errors.As(err, &ae) {
		return redact.ErrorCode(ae)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DEADLINE_EXCEEDED"
	}
	return "REQUEST_FAILED"
}

func isDenied(err error) bool { return deniedCodes[errorCode(err)] }

func isCode(err error, codes ...string) bool {
	c := errorCode(err)
	for _, x := range codes {
		if c == x {
			return true
		}
	}
	return false
}

func retryable(err error) bool {
	c := errorCode(err)
	return c == "Throttling" || c == "ThrottlingException" || c == "RequestLimitExceeded" || c == "DEADLINE_EXCEEDED"
}

// ---- coverage ---------------------------------------------------------------

type coverage struct {
	mu sync.Mutex
	m  map[string]*domain.CoverageEntry
}

func newCoverage() *coverage { return &coverage{m: map[string]*domain.CoverageEntry{}} }

func (c *coverage) get(collector, region string) *domain.CoverageEntry {
	k := collector + "|" + region
	e, ok := c.m[k]
	if !ok {
		e = &domain.CoverageEntry{Collector: collector, Region: region, Status: domain.CoverageComplete}
		c.m[k] = e
	}
	return e
}

func (c *coverage) page(collector, region string, items int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.get(collector, region)
	e.Pages++
	e.Count += items
}

// listFailed: the listing itself failed; nothing (more) of this service/region is known.
func (c *coverage) listFailed(collector, region string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.get(collector, region)
	code := errorCode(err)
	switch {
	case isDenied(err) && e.Count == 0:
		e.Status = domain.CoverageDenied
	case e.Count > 0:
		e.Status = domain.CoveragePartial
	default:
		e.Status = domain.CoverageError
	}
	e.ErrorCode = code
}

// detailFailed: an attribute call failed for one resource; the service is PARTIAL.
func (c *coverage) detailFailed(collector, region string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.get(collector, region)
	if e.Status == domain.CoverageComplete {
		e.Status = domain.CoveragePartial
	}
	if e.ErrorCode == "" {
		e.ErrorCode = errorCode(err)
	}
}

func (c *coverage) note(collector, region, detail string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.get(collector, region)
	if e.Detail == "" {
		e.Detail = detail
	}
}

func (c *coverage) list() domain.Coverage {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(domain.Coverage, 0, len(c.m))
	for _, e := range c.m {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Collector != out[j].Collector {
			return out[i].Collector < out[j].Collector
		}
		return out[i].Region < out[j].Region
	})
	return out
}

// ---- helpers ------------------------------------------------------------------

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func setPath(m map[string]any, path string, v any) {
	parts := strings.Split(path, ".")
	cur := m
	for _, p := range parts[:len(parts)-1] {
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
	cur[parts[len(parts)-1]] = v
}

// lastSegment returns the part after the last "/" of an ARN resource.
func lastSegment(arn string) string {
	if i := strings.LastIndex(arn, "/"); i >= 0 {
		return arn[i+1:]
	}
	return arn
}

func fieldErr(rec *domain.RawRecord, path string, err error) {
	if rec.FieldErrors == nil {
		rec.FieldErrors = map[string]string{}
	}
	rec.FieldErrors[path] = errorCode(err)
}

var errTooManyPages = fmt.Errorf("pagination exceeded the page limit")
