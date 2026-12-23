// Package policies embeds the Rego policy bundle and the default baseline so the
// scanner evaluates a fixed, hashed bundle and never loads user-supplied rules.
package policies

import "embed"

// Bundle holds the Rego modules (library and rules).
//
//go:embed lib aws kubernetes azure
var Bundle embed.FS

// Catalog holds the catalog and the default baseline.
//
//go:embed catalog/*.json
var Catalog embed.FS
