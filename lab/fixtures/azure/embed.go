// Package azurefixtures embeds the DEMO azure-resource-graph fixture used by Azure DEMO sources.
package azurefixtures

import _ "embed"

// Demo is a fictitious subscription recorded as Resource Graph rows.
//
//go:embed demo-subscription.json
var Demo []byte
