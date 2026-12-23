// Package azure is the read-only Azure collector (E2, ADR-0010). Inventory comes
// from Azure Resource Graph, which is read-only by construction; the queries
// project only the properties the rules need. The same mapper turns live
// query rows and the recorded DEMO rows into canonical records.
package azure

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"cloud-security-scanner/internal/domain"
)

// Provider is the canonical provider name of Azure records.
const Provider = "azure"

// Canonical types (internal/normalize/schema.go).
const (
	TypeStorage = "azure.storage.account"
	TypeNSG     = "azure.network.nsg"
	TypeNIC     = "azure.network.nic"
	TypeVM      = "azure.compute.vm"
	// Coverage extension C1 (ADR-0011).
	TypeKeyVault = "azure.keyvault.vault"
	TypeSQL      = "azure.sql.server"
	TypeWebApp   = "azure.web.site"
)

// Query names; each maps to one KQL query and one or more coverage collectors.
const (
	QueryStorage  = "storage"
	QueryNSG      = "nsg"
	QueryNIC      = "nic"
	QueryVM       = "vm"
	QueryKeyVault = "keyvault"
	QuerySQL      = "sql"
	QueryWebApp   = "web"
)

// QueryNames in execution order.
var QueryNames = []string{QueryStorage, QueryNSG, QueryNIC, QueryVM, QueryKeyVault, QuerySQL, QueryWebApp}

// QueryResult is what one Resource Graph query returned (live or recorded).
type QueryResult struct {
	Status    domain.CoverageStatus `json:"status"`
	ErrorCode string                `json:"error_code,omitempty"`
	Pages     int                   `json:"pages"`
	Rows      []map[string]any      `json:"rows"`
}

// Results are keyed by query name.
type Results map[string]QueryResult

// Mapper builds records for one subscription scope.
type Mapper struct {
	Collector  string // "azure" (live) or "fixture"
	ObservedAt time.Time
}

func str(row map[string]any, k string) string {
	s, _ := row[k].(string)
	return s
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// keyFor builds the key of an ARM id. Azure ids are case-insensitive: they are
// lower-cased so that references from other resources resolve.
func keyFor(sub, location, typ, id string) string {
	return domain.ResourceKey(Provider, lower(sub), lower(location), typ, lower(id))
}

func tagsOf(row map[string]any) map[string]string {
	out := map[string]string{}
	if t, ok := row["tags"].(map[string]any); ok {
		for k, v := range t {
			if s, ok := v.(string); ok {
				out[k] = s
			}
		}
	}
	return out
}

func (m Mapper) base(row map[string]any, typ, op string) (domain.RawRecord, map[string]any) {
	data := map[string]any{"name": str(row, "name"), "resource_group": lower(str(row, "resourceGroup")), "tags": tagsOf(row)}
	sub := lower(str(row, "subscriptionId"))
	loc := lower(str(row, "location"))
	return domain.RawRecord{
		Provider: Provider, ScopeID: sub, Region: loc, Type: typ, NativeID: lower(str(row, "id")),
		Key: keyFor(sub, loc, typ, str(row, "id")), Name: str(row, "name"), Data: data,
		Collector: m.Collector, Operation: "resourcegraph:" + op, ObservedAt: m.ObservedAt.UTC(),
	}, data
}

// setBool copies a boolean column: null is UNKNOWN unless the API documents a
// default, in which case the default is recorded as derived (MEDIUM confidence).
func setBool(rec *domain.RawRecord, data map[string]any, row map[string]any, col, field string, def *bool) {
	switch v := row[col].(type) {
	case bool:
		data[field] = v
	case nil:
		if def != nil {
			data[field] = *def
			rec.Derived = append(rec.Derived, field)
		} else {
			rec.Unknown = append(rec.Unknown, field)
		}
	default:
		rec.FieldErrors[field] = "not a boolean"
	}
}

func setString(rec *domain.RawRecord, data map[string]any, row map[string]any, col, field, def string) {
	switch v := row[col].(type) {
	case string:
		data[field] = v
	case nil:
		if def != "" {
			data[field] = def
			rec.Derived = append(rec.Derived, field)
		} else {
			rec.Unknown = append(rec.Unknown, field)
		}
	default:
		rec.FieldErrors[field] = "not a string"
	}
}

var (
	vTrue  = true
	vFalse = false
)

// Storage maps a storage account row.
func (m Mapper) Storage(row map[string]any) domain.RawRecord {
	rec, data := m.base(row, TypeStorage, "storageaccounts")
	rec.FieldErrors = map[string]string{}
	// allowBlobPublicAccess: null on older accounts has no single documented meaning -> UNKNOWN.
	setBool(&rec, data, row, "allowBlobPublicAccess", "allow_blob_public_access", nil)
	setBool(&rec, data, row, "supportsHttpsTrafficOnly", "https_only", nil)
	// minimumTlsVersion: "The default interpretation is TLS 1.0 for this property."
	setString(&rec, data, row, "minimumTlsVersion", "minimum_tls_version", "TLS1_0")
	// publicNetworkAccess: null leaves access governed by the network rules, i.e. enabled.
	setString(&rec, data, row, "publicNetworkAccess", "public_network_access", "Enabled")
	// networkAcls.defaultAction defaults to Allow.
	setString(&rec, data, row, "defaultAction", "network_default_action", "Allow")
	// allowSharedKeyAccess: "null ... is equivalent to true".
	setBool(&rec, data, row, "allowSharedKeyAccess", "allow_shared_key_access", &vTrue)
	return rec
}

// KeyVault maps a key vault row (vault settings only; keys, secrets and
// certificates are never read).
func (m Mapper) KeyVault(row map[string]any) domain.RawRecord {
	rec, data := m.base(row, TypeKeyVault, "vaults")
	rec.FieldErrors = map[string]string{}
	// enablePurgeProtection: absent until enabled (enabling is irreversible) -> false.
	setBool(&rec, data, row, "enablePurgeProtection", "purge_protection", &vFalse)
	// publicNetworkAccess and networkAcls.defaultAction: absent means enabled / Allow.
	setString(&rec, data, row, "publicNetworkAccess", "public_network_access", "Enabled")
	setString(&rec, data, row, "defaultAction", "network_default_action", "Allow")
	return rec
}

// SQLServer maps an Azure SQL logical server row (no database is opened).
func (m Mapper) SQLServer(row map[string]any) domain.RawRecord {
	rec, data := m.base(row, TypeSQL, "servers")
	rec.FieldErrors = map[string]string{}
	setString(&rec, data, row, "publicNetworkAccess", "public_network_access", "Enabled")
	// minimalTlsVersion: null has no single documented meaning across server ages -> UNKNOWN.
	setString(&rec, data, row, "minimalTlsVersion", "minimal_tls_version", "")
	return rec
}

// WebApp maps an App Service (web/function app) row.
func (m Mapper) WebApp(row map[string]any) domain.RawRecord {
	rec, data := m.base(row, TypeWebApp, "sites")
	rec.FieldErrors = map[string]string{}
	// httpsOnly defaults to false.
	setBool(&rec, data, row, "httpsOnly", "https_only", &vFalse)
	return rec
}

// NSG maps a network security group row. Rule descriptions are never copied.
func (m Mapper) NSG(row map[string]any, nicKeys []string) domain.RawRecord {
	rec, data := m.base(row, TypeNSG, "networksecuritygroups")
	rec.FieldErrors = map[string]string{}
	raw, ok := row["securityRules"].([]any)
	switch {
	case row["securityRules"] == nil:
		data["security_rules"] = []any{}
	case !ok:
		rec.FieldErrors["security_rules"] = "not a list"
	default:
		rules := make([]any, 0, len(raw))
		for _, x := range raw {
			r, _ := x.(map[string]any)
			p, _ := r["properties"].(map[string]any)
			if p == nil {
				rec.FieldErrors["security_rules"] = "rule without properties"
				break
			}
			rules = append(rules, map[string]any{
				"name": str(r, "name"), "direction": str(p, "direction"), "access": str(p, "access"),
				"protocol": str(p, "protocol"), "priority": p["priority"],
				"source_prefixes":   union(p, "sourceAddressPrefix", "sourceAddressPrefixes"),
				"destination_ports": union(p, "destinationPortRange", "destinationPortRanges"),
			})
		}
		data["security_rules"] = rules
	}
	data["links"] = map[string]any{"subnets": idList(row["subnets"]), "network_interfaces": nicKeys}
	return rec
}

// union merges a scalar column and a list column into one sorted list.
func union(p map[string]any, single, multi string) []any {
	set := map[string]bool{}
	if s, ok := p[single].(string); ok && s != "" {
		set[s] = true
	}
	if l, ok := p[multi].([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok && s != "" {
				set[s] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Strings(out)
	res := make([]any, len(out))
	for i, s := range out {
		res[i] = s
	}
	return res
}

// idList reads [{id: ...}] into sorted lower-cased ids.
func idList(v any) []string {
	l, _ := v.([]any)
	out := make([]string, 0, len(l))
	for _, x := range l {
		if o, ok := x.(map[string]any); ok {
			if id := lower(str(o, "id")); id != "" {
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out
}

type nicInfo struct {
	key      string
	publicIP bool
	vmID     string
	nsgKey   string
	subnets  []string
}

// NIC maps a network interface row (private addresses are not copied).
func (m Mapper) NIC(row map[string]any) (domain.RawRecord, nicInfo) {
	rec, data := m.base(row, TypeNIC, "networkinterfaces")
	rec.FieldErrors = map[string]string{}
	sub, loc := lower(str(row, "subscriptionId")), lower(str(row, "location"))
	info := nicInfo{key: rec.Key}
	cfgs, ok := row["ipConfigurations"].([]any)
	if !ok && row["ipConfigurations"] != nil {
		rec.FieldErrors["public_ip"] = "ipConfigurations not a list"
	}
	for _, x := range cfgs {
		c, _ := x.(map[string]any)
		p, _ := c["properties"].(map[string]any)
		if pip, ok := p["publicIPAddress"].(map[string]any); ok && str(pip, "id") != "" {
			info.publicIP = true
		}
		if sn, ok := p["subnet"].(map[string]any); ok && str(sn, "id") != "" {
			info.subnets = append(info.subnets, lower(str(sn, "id")))
		}
	}
	if _, bad := rec.FieldErrors["public_ip"]; !bad {
		data["public_ip"] = info.publicIP
	}
	links := map[string]any{}
	if vm := lower(str(row, "vmId")); vm != "" {
		info.vmID = vm
		links["vm"] = keyFor(sub, loc, TypeVM, vm)
	}
	if nsg := lower(str(row, "nsgId")); nsg != "" {
		info.nsgKey = keyFor(sub, loc, TypeNSG, nsg)
		links["nsg"] = info.nsgKey
	}
	data["links"] = links
	if _, ok := links["vm"]; !ok {
		rec.NotApplic = append(rec.NotApplic, "links.vm")
	}
	if _, ok := links["nsg"]; !ok {
		rec.NotApplic = append(rec.NotApplic, "links.nsg")
	}
	return rec, info
}

// VM maps virtual machine metadata. osProfile secrets (admin password, custom
// data) are not returned by Resource Graph and are never projected.
func (m Mapper) VM(row map[string]any, nics map[string]nicInfo, nicsKnown bool, subnetNSG map[string][]string) domain.RawRecord {
	rec, data := m.base(row, TypeVM, "virtualmachines")
	rec.FieldErrors = map[string]string{}
	setString(&rec, data, row, "osType", "os_type", "")
	switch str(row, "osType") {
	case "Windows":
		rec.NotApplic = append(rec.NotApplic, "password_authentication_disabled")
	default:
		setBool(&rec, data, row, "disablePasswordAuthentication", "password_authentication_disabled", nil)
	}
	// encryptionAtHost: disabled unless set to true.
	setBool(&rec, data, row, "encryptionAtHost", "encryption_at_host", &vFalse)
	ids := idList(row["nics"])
	sub, loc := lower(str(row, "subscriptionId")), lower(str(row, "location"))
	nicKeys := make([]string, 0, len(ids))
	public, complete := false, nicsKnown
	sgSet := map[string]bool{}
	for _, id := range ids {
		k := keyFor(sub, loc, TypeNIC, id)
		nicKeys = append(nicKeys, k)
		info, ok := nics[k]
		if !ok {
			complete = false
			continue
		}
		public = public || info.publicIP
		if info.nsgKey != "" {
			sgSet[info.nsgKey] = true
		}
		for _, sn := range info.subnets {
			for _, nsg := range subnetNSG[sn] {
				sgSet[nsg] = true
			}
		}
	}
	links := map[string]any{"network_interfaces": nicKeys}
	if complete {
		data["network"] = map[string]any{"public_ip": public}
		sgs := make([]string, 0, len(sgSet))
		for k := range sgSet {
			sgs = append(sgs, k)
		}
		sort.Strings(sgs)
		links["security_groups"] = sgs
	} else {
		rec.Unknown = append(rec.Unknown, "network.public_ip", "links.security_groups")
	}
	data["links"] = links
	return rec
}

// Map turns query results into records and coverage. Coverage collectors are
// "azure.storage", "azure.network" (NSG and NIC queries) and "azure.compute".
func (m Mapper) Map(res Results) ([]domain.RawRecord, domain.Coverage, error) {
	var recs []domain.RawRecord
	cov := domain.Coverage{}
	entry := func(collector string, names ...string) {
		e := domain.CoverageEntry{Collector: collector, Region: "global", Status: domain.CoverageComplete}
		for _, n := range names {
			r, ok := res[n]
			if !ok {
				e.Status, e.ErrorCode, e.Detail = domain.CoverageSkipped, "NOT_QUERIED", "query "+n+" not run"
				continue
			}
			e.Pages += r.Pages
			e.Count += len(r.Rows)
			if r.Status != domain.CoverageComplete && r.Status != "" {
				if e.Status == domain.CoverageComplete && e.Count > 0 {
					e.Status = domain.CoveragePartial
				} else {
					e.Status = r.Status
				}
				e.ErrorCode = r.ErrorCode
				e.Detail = "query " + n + ": " + string(r.Status)
			}
		}
		cov = append(cov, e)
	}
	entry("azure.storage", QueryStorage)
	entry("azure.network", QueryNSG, QueryNIC)
	entry("azure.compute", QueryVM)
	entry("azure.keyvault", QueryKeyVault)
	entry("azure.sql", QuerySQL)
	entry("azure.web", QueryWebApp)
	for _, q := range []struct {
		name string
		fn   func(map[string]any) domain.RawRecord
	}{{QueryKeyVault, m.KeyVault}, {QuerySQL, m.SQLServer}, {QueryWebApp, m.WebApp}} {
		for _, row := range res[q.name].Rows {
			if err := validRow(row); err != nil {
				return nil, nil, err
			}
			recs = append(recs, q.fn(row))
		}
	}

	for _, row := range res[QueryStorage].Rows {
		if err := validRow(row); err != nil {
			return nil, nil, err
		}
		recs = append(recs, m.Storage(row))
	}
	nics := map[string]nicInfo{}
	nicsByNSG := map[string][]string{}
	for _, row := range res[QueryNIC].Rows {
		if err := validRow(row); err != nil {
			return nil, nil, err
		}
		r, info := m.NIC(row)
		nics[info.key] = info
		if info.nsgKey != "" {
			nicsByNSG[info.nsgKey] = append(nicsByNSG[info.nsgKey], info.key)
		}
		recs = append(recs, r)
	}
	subnetNSG := map[string][]string{}
	for _, row := range res[QueryNSG].Rows {
		if err := validRow(row); err != nil {
			return nil, nil, err
		}
		key := keyFor(str(row, "subscriptionId"), str(row, "location"), TypeNSG, str(row, "id"))
		for _, sn := range idList(row["subnets"]) {
			subnetNSG[sn] = append(subnetNSG[sn], key)
		}
		keys := nicsByNSG[key]
		sort.Strings(keys)
		recs = append(recs, m.NSG(row, keys))
	}
	nicsKnown := res[QueryNIC].Status == domain.CoverageComplete
	for _, row := range res[QueryVM].Rows {
		if err := validRow(row); err != nil {
			return nil, nil, err
		}
		recs = append(recs, m.VM(row, nics, nicsKnown, subnetNSG))
	}
	sort.SliceStable(recs, func(i, j int) bool { return recs[i].Key < recs[j].Key })
	return recs, cov, nil
}

func validRow(row map[string]any) error {
	for _, k := range []string{"id", "name", "subscriptionId", "location"} {
		if str(row, k) == "" {
			return fmt.Errorf("resource graph row without %s", k)
		}
	}
	return nil
}
