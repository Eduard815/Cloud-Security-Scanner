package azure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resourcegraph/armresourcegraph"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/redact"
)

// Scope is what the operator authorized: subscriptions and, optionally, resource groups.
type Scope struct {
	Subscriptions  []string `json:"subscriptions"`
	ResourceGroups []string `json:"resource_groups,omitempty"`
}

var (
	guid    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	rgName  = regexp.MustCompile(`^[-\w.()]{1,89}[-\w()]$`)
	maxSubs = 10
)

// Validate checks the scope. Resource group names are validated here because
// they are placed in the KQL filter (Resource Graph has no query parameters).
func (s Scope) Validate() error {
	if len(s.Subscriptions) == 0 || len(s.Subscriptions) > maxSubs {
		return redact.NewSafe("SCOPE_INVALID_SUBSCRIPTIONS", fmt.Sprintf("between 1 and %d subscription ids are required", maxSubs), false, nil)
	}
	for _, sub := range s.Subscriptions {
		if !guid.MatchString(sub) {
			return redact.NewSafe("SCOPE_INVALID_SUBSCRIPTIONS", "subscription ids must be GUIDs", false, nil)
		}
	}
	if len(s.ResourceGroups) > 50 {
		return redact.NewSafe("SCOPE_INVALID_RESOURCE_GROUPS", "at most 50 resource groups", false, nil)
	}
	for _, rg := range s.ResourceGroups {
		if !rgName.MatchString(rg) {
			return redact.NewSafe("SCOPE_INVALID_RESOURCE_GROUPS", "invalid resource group name", false, nil)
		}
	}
	return nil
}

// Queries project only the properties the rules read (data minimization).
var Queries = map[string]string{
	QueryStorage: `Resources | where type =~ 'microsoft.storage/storageaccounts'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` allowBlobPublicAccess = properties.allowBlobPublicAccess, supportsHttpsTrafficOnly = properties.supportsHttpsTrafficOnly,` +
		` minimumTlsVersion = properties.minimumTlsVersion, publicNetworkAccess = properties.publicNetworkAccess,` +
		` defaultAction = properties.networkAcls.defaultAction, allowSharedKeyAccess = properties.allowSharedKeyAccess`,
	QueryNSG: `Resources | where type =~ 'microsoft.network/networksecuritygroups'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` securityRules = properties.securityRules, subnets = properties.subnets`,
	QueryNIC: `Resources | where type =~ 'microsoft.network/networkinterfaces'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` vmId = tostring(properties.virtualMachine.id), nsgId = tostring(properties.networkSecurityGroup.id),` +
		` ipConfigurations = properties.ipConfigurations`,
	QueryVM: `Resources | where type =~ 'microsoft.compute/virtualmachines'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` osType = tostring(properties.storageProfile.osDisk.osType),` +
		` disablePasswordAuthentication = properties.osProfile.linuxConfiguration.disablePasswordAuthentication,` +
		` encryptionAtHost = properties.securityProfile.encryptionAtHost, nics = properties.networkProfile.networkInterfaces`,
	QueryKeyVault: `Resources | where type =~ 'microsoft.keyvault/vaults'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` enablePurgeProtection = properties.enablePurgeProtection, publicNetworkAccess = properties.publicNetworkAccess,` +
		` defaultAction = properties.networkAcls.defaultAction`,
	QuerySQL: `Resources | where type =~ 'microsoft.sql/servers'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags,` +
		` publicNetworkAccess = properties.publicNetworkAccess, minimalTlsVersion = properties.minimalTlsVersion`,
	QueryWebApp: `Resources | where type =~ 'microsoft.web/sites'` +
		` | project id, name, type, location, resourceGroup, subscriptionId, tags, httpsOnly = properties.httpsOnly`,
}

// KQL returns the query for name with the resource group filter of the scope.
func (s Scope) KQL(name string) string {
	q := Queries[name]
	if len(s.ResourceGroups) == 0 {
		return q
	}
	quoted := make([]string, len(s.ResourceGroups))
	for i, rg := range s.ResourceGroups {
		quoted[i] = "'" + strings.ToLower(rg) + "'" // names validated against rgName: no quotes possible
	}
	head, tail, _ := strings.Cut(q, " | project ")
	return head + " | where resourceGroup in~ (" + strings.Join(quoted, ", ") + ") | project " + tail
}

// Querier runs one Resource Graph query page.
type Querier interface {
	Query(ctx context.Context, subscriptions []string, kql, skipToken string) (rows []map[string]any, next string, err error)
}

// ARG is the Resource Graph implementation of Querier.
type ARG struct{ client *armresourcegraph.Client }

// NewARG builds a client from a credential (azidentity in the worker and CLI).
func NewARG(cred azcore.TokenCredential, opts *arm.ClientOptions) (*ARG, error) {
	c, err := armresourcegraph.NewClient(cred, opts)
	if err != nil {
		return nil, fmt.Errorf("resource graph client: %w", err)
	}
	return &ARG{client: c}, nil
}

// Query runs one page with the object-array result format.
func (a *ARG) Query(ctx context.Context, subscriptions []string, kql, skipToken string) ([]map[string]any, string, error) {
	opts := &armresourcegraph.QueryRequestOptions{ResultFormat: to.Ptr(armresourcegraph.ResultFormatObjectArray), Top: to.Ptr[int32](1000)}
	if skipToken != "" {
		opts.SkipToken = &skipToken
	}
	subs := make([]*string, len(subscriptions))
	for i := range subscriptions {
		subs[i] = &subscriptions[i]
	}
	resp, err := a.client.Resources(ctx, armresourcegraph.QueryRequest{Query: &kql, Subscriptions: subs, Options: opts}, nil)
	if err != nil {
		return nil, "", err
	}
	data, ok := resp.Data.([]any)
	if !ok {
		return nil, "", errors.New("resource graph returned an unexpected result format")
	}
	rows := make([]map[string]any, 0, len(data))
	for _, x := range data {
		if m, ok := x.(map[string]any); ok {
			rows = append(rows, m)
		}
	}
	next := ""
	if resp.SkipToken != nil {
		next = *resp.SkipToken
	}
	return rows, next, nil
}

// Collector runs the queries and maps the rows.
type Collector struct {
	Q        Querier
	MaxPages int
	Now      func() time.Time
}

// New returns a collector.
func New(q Querier) *Collector { return &Collector{Q: q, MaxPages: 50, Now: time.Now} }

// Collect runs every query. A denied query is DENIED coverage, never "no resources".
func (c *Collector) Collect(ctx context.Context, s Scope) ([]domain.RawRecord, domain.Coverage, error) {
	if err := s.Validate(); err != nil {
		return nil, nil, err
	}
	res := Results{}
	for _, name := range QueryNames {
		res[name] = c.run(ctx, s, name)
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
	}
	return Mapper{Collector: "azure", ObservedAt: c.Now()}.Map(res)
}

func (c *Collector) run(ctx context.Context, s Scope, name string) QueryResult {
	var r QueryResult
	token := ""
	for {
		rows, next, err := c.Q.Query(ctx, s.Subscriptions, s.KQL(name), token)
		if err != nil {
			r.Status, r.ErrorCode = classify(err)
			if len(r.Rows) > 0 {
				r.Status = domain.CoveragePartial
			}
			return r
		}
		r.Pages++
		r.Rows = append(r.Rows, rows...)
		if next == "" {
			r.Status = domain.CoverageComplete
			return r
		}
		if r.Pages >= c.MaxPages {
			r.Status, r.ErrorCode = domain.CoveragePartial, "PAGE_LIMIT"
			return r
		}
		token = next
	}
}

func classify(err error) (domain.CoverageStatus, string) {
	var re *azcore.ResponseError
	if errors.As(err, &re) {
		code := redact.Truncate(re.ErrorCode, 64)
		if code == "" {
			code = http.StatusText(re.StatusCode)
		}
		if re.StatusCode == http.StatusForbidden {
			return domain.CoverageDenied, code
		}
		return domain.CoverageError, code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return domain.CoverageError, "Timeout"
	}
	return domain.CoverageError, "REQUEST_FAILED"
}
