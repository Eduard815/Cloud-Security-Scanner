// Unit tests of the Azure mapper on inline rows, and of the Resource Graph path
// through the real Azure SDK against a local TLS test server (not Azure).
package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	azfake "github.com/Azure/azure-sdk-for-go/sdk/azcore/fake"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"

	"cloud-security-scanner/internal/domain"
	"cloud-security-scanner/internal/normalize"
)

const sub = "00000000-0000-4000-8000-000000000001"

var at = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

func row(typ, name string, extra map[string]any) map[string]any {
	r := map[string]any{
		"id":             "/subscriptions/" + sub + "/resourceGroups/RG-Lab/providers/" + typ + "/" + name,
		"name":           name,
		"type":           strings.ToLower(typ),
		"location":       "westeurope",
		"resourceGroup":  "RG-Lab",
		"subscriptionId": sub,
		"tags":           map[string]any{"owner": "team-a"},
	}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func normalized(t *testing.T, recs []domain.RawRecord) map[string]domain.Resource {
	t.Helper()
	out := map[string]domain.Resource{}
	for _, r := range recs {
		res, _, err := normalize.New().Normalize(r)
		if err != nil {
			t.Fatalf("normalize %s: %v", r.NativeID, err)
		}
		out[res.Type+"/"+res.Name] = res
	}
	return out
}

func TestStorageNullsFollowDocumentedDefaultsOrStayUnknown(t *testing.T) {
	recs, _, err := Mapper{Collector: "test", ObservedAt: at}.Map(Results{QueryStorage: {Status: domain.CoverageComplete, Rows: []map[string]any{
		row("Microsoft.Storage/storageAccounts", "olddata", map[string]any{"allowBlobPublicAccess": nil, "supportsHttpsTrafficOnly": true,
			"minimumTlsVersion": nil, "publicNetworkAccess": nil, "defaultAction": "Deny", "allowSharedKeyAccess": nil}),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	s := normalized(t, recs)["azure.storage.account/olddata"]
	if s.FieldStates["allow_blob_public_access"] != domain.FieldUnknown {
		t.Errorf("allowBlobPublicAccess null has no documented meaning: %v", s.FieldStates["allow_blob_public_access"])
	}
	for f, want := range map[string]any{"minimum_tls_version": "TLS1_0", "public_network_access": "Enabled", "allow_shared_key_access": true} {
		if v, _ := normalize.GetPath(s.Attributes, f); v != want {
			t.Errorf("%s = %v, want documented default %v", f, v, want)
		}
	}
	if strings.Join(s.Derived, ",") != "allow_shared_key_access,minimum_tls_version,public_network_access" {
		t.Errorf("defaults must be recorded as derived: %v", s.Derived)
	}
	if s.Key != "azure:"+sub+":westeurope:azure.storage.account:/subscriptions/"+sub+"/resourcegroups/rg-lab/providers/microsoft.storage/storageaccounts/olddata" {
		t.Errorf("key must use the lower-cased ARM id: %s", s.Key)
	}
}

func networkRows() Results {
	nicID := "/subscriptions/" + sub + "/resourceGroups/RG-Lab/providers/Microsoft.Network/networkInterfaces/vm1-nic"
	subnet := "/subscriptions/" + sub + "/resourceGroups/RG-Lab/providers/Microsoft.Network/virtualNetworks/vnet/subnets/app"
	return Results{
		QueryNIC: {Status: domain.CoverageComplete, Rows: []map[string]any{row("Microsoft.Network/networkInterfaces", "vm1-nic", map[string]any{
			"vmId":  "/subscriptions/" + sub + "/resourceGroups/RG-Lab/providers/Microsoft.Compute/virtualMachines/vm1",
			"nsgId": "",
			"ipConfigurations": []any{map[string]any{"properties": map[string]any{
				"privateIPAddress": "10.0.0.4", "publicIPAddress": map[string]any{"id": "/subscriptions/x/publicIPAddresses/pip"},
				"subnet": map[string]any{"id": subnet}}}},
		})}},
		QueryNSG: {Status: domain.CoverageComplete, Rows: []map[string]any{row("Microsoft.Network/networkSecurityGroups", "app-nsg", map[string]any{
			"subnets": []any{map[string]any{"id": strings.ToUpper(subnet)}},
			"securityRules": []any{map[string]any{"name": "ssh", "properties": map[string]any{"direction": "Inbound", "access": "Allow",
				"protocol": "Tcp", "priority": 100.0, "sourceAddressPrefix": "*", "destinationPortRange": "22", "description": "DESCRIPTION_MUST_NOT_LEAK"}}},
		})}},
		QueryVM: {Status: domain.CoverageComplete, Rows: []map[string]any{row("Microsoft.Compute/virtualMachines", "vm1", map[string]any{
			"osType": "Linux", "disablePasswordAuthentication": false, "encryptionAtHost": nil, "nics": []any{map[string]any{"id": nicID}},
		})}},
	}
}

func TestVMExposureResolvesThroughNICAndSubnetNSG(t *testing.T) {
	recs, _, err := Mapper{ObservedAt: at}.Map(networkRows())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(recs)
	if strings.Contains(string(b), "DESCRIPTION_MUST_NOT_LEAK") || strings.Contains(string(b), "10.0.0.4") {
		t.Error("rule descriptions and private addresses must not be copied")
	}
	res := normalized(t, recs)
	vm := res["azure.compute.vm/vm1"]
	if v, _ := normalize.GetPath(vm.Attributes, "network.public_ip"); v != true {
		t.Errorf("VM public IP through its NIC: %v", vm.Attributes)
	}
	sgs, _ := normalize.GetPath(vm.Attributes, "links.security_groups")
	nsg := res["azure.network.nsg/app-nsg"]
	if l, ok := sgs.([]string); !ok || len(l) != 1 || l[0] != nsg.Key {
		t.Errorf("subnet NSG must protect the VM (case-insensitive ids): %v vs %s", sgs, nsg.Key)
	}
	if vm.Attributes["encryption_at_host"] != false || vm.Derived[0] != "encryption_at_host" {
		t.Errorf("encryption at host default: %v %v", vm.Attributes["encryption_at_host"], vm.Derived)
	}
	rules := nsg.Attributes["security_rules"].([]any)
	if r := rules[0].(map[string]any); r["destination_ports"].([]any)[0] != "22" || r["source_prefixes"].([]any)[0] != "*" {
		t.Errorf("rule mapping: %v", r)
	}
}

func TestDeniedNICQueryMakesVMExposureUnknown(t *testing.T) {
	r := networkRows()
	r[QueryNIC] = QueryResult{Status: domain.CoverageDenied, ErrorCode: "AuthorizationFailed"}
	recs, cov, err := Mapper{ObservedAt: at}.Map(r)
	if err != nil {
		t.Fatal(err)
	}
	vm := normalized(t, recs)["azure.compute.vm/vm1"]
	if vm.FieldStates["network.public_ip"] != domain.FieldUnknown || vm.FieldStates["links.security_groups"] != domain.FieldUnknown {
		t.Errorf("without the NIC inventory exposure is UNKNOWN, not false: %v", vm.FieldStates)
	}
	for _, e := range cov {
		if e.Collector == "azure.network" && (e.Status != domain.CoveragePartial || e.ErrorCode != "AuthorizationFailed") {
			t.Errorf("network coverage: %+v", e)
		}
	}
}

func TestScopeAndKQL(t *testing.T) {
	s := Scope{Subscriptions: []string{sub}, ResourceGroups: []string{"RG-Lab", "app.rg(1)"}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	q := s.KQL(QueryStorage)
	if !strings.Contains(q, "| where resourceGroup in~ ('rg-lab', 'app.rg(1)') | project id,") {
		t.Errorf("resource group filter: %s", q)
	}
	for _, bad := range []Scope{{}, {Subscriptions: []string{"not-a-guid"}}, {Subscriptions: []string{sub}, ResourceGroups: []string{"x') | project secret"}},
		{Subscriptions: []string{sub}, ResourceGroups: []string{"ends."}}} {
		if bad.Validate() == nil {
			t.Errorf("scope accepted: %+v", bad)
		}
	}
	for name, q := range Queries {
		if strings.Contains(q, "properties)") || strings.Contains(strings.ToLower(q), "customdata") || strings.Contains(strings.ToLower(q), "adminpassword") {
			t.Errorf("query %s projects more than the rules need", name)
		}
	}
}

// argServer imitates the Resource Graph REST endpoint: two pages of storage
// accounts, a 403 on the VM query, empty results otherwise.
func argServer(t *testing.T, seen *[]map[string]any, mu *sync.Mutex) *httptest.Server {
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/providers/Microsoft.ResourceGraph/resources" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			http.Error(w, "no token", http.StatusUnauthorized)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		*seen = append(*seen, body)
		mu.Unlock()
		q, _ := body["query"].(string)
		opts, _ := body["options"].(map[string]any)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(q, "virtualmachines"):
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":"AuthorizationFailed","message":"no read on compute"}}`))
		case strings.Contains(q, "storageaccounts") && opts["$skipToken"] == nil:
			_ = json.NewEncoder(w).Encode(map[string]any{"totalRecords": 2, "count": 1, "resultTruncated": "false", "$skipToken": "page2",
				"data": []any{row("Microsoft.Storage/storageAccounts", "a1", map[string]any{"allowBlobPublicAccess": true, "supportsHttpsTrafficOnly": true,
					"minimumTlsVersion": "TLS1_2", "publicNetworkAccess": "Enabled", "defaultAction": "Allow", "allowSharedKeyAccess": false})}})
		case strings.Contains(q, "storageaccounts"):
			_ = json.NewEncoder(w).Encode(map[string]any{"totalRecords": 2, "count": 1, "resultTruncated": "false",
				"data": []any{row("Microsoft.Storage/storageAccounts", "a2", map[string]any{"allowBlobPublicAccess": false})}})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"totalRecords": 0, "count": 0, "resultTruncated": "false", "data": []any{}})
		}
	}))
}

func TestResourceGraphThroughTheSDK(t *testing.T) {
	var seen []map[string]any
	var mu sync.Mutex
	srv := argServer(t, &seen, &mu)
	defer srv.Close()
	q, err := NewARG(&azfake.TokenCredential{}, &arm.ClientOptions{ClientOptions: policy.ClientOptions{
		Cloud: cloud.Configuration{ActiveDirectoryAuthorityHost: srv.URL, Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
			cloud.ResourceManager: {Endpoint: srv.URL, Audience: "https://management.azure.com"}}},
		Transport: srv.Client(),
		Retry:     policy.RetryOptions{MaxRetries: -1},
	}})
	if err != nil {
		t.Fatal(err)
	}
	c := New(q)
	c.Now = func() time.Time { return at }
	recs, cov, err := c.Collect(context.Background(), Scope{Subscriptions: []string{sub}})
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 2 {
		t.Fatalf("want 2 storage accounts over 2 pages, got %d", len(recs))
	}
	got := map[string]domain.CoverageEntry{}
	for _, e := range cov {
		got[e.Collector] = e
	}
	if e := got["azure.storage"]; e.Status != domain.CoverageComplete || e.Pages != 2 || e.Count != 2 {
		t.Errorf("storage coverage: %+v", e)
	}
	if e := got["azure.compute"]; e.Status != domain.CoverageDenied || e.ErrorCode != "AuthorizationFailed" {
		t.Errorf("a 403 must be DENIED coverage: %+v", e)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, b := range seen {
		subs, _ := b["subscriptions"].([]any)
		opts, _ := b["options"].(map[string]any)
		if len(subs) != 1 || subs[0] != sub || opts["resultFormat"] != "objectArray" {
			t.Errorf("request body: %v", b)
		}
	}
}
