// Package awsfixtures embeds the DEMO aws-collection fixture used by DEMO sources.
package awsfixtures

import _ "embed"

// Demo is a fictitious account recorded in the live collector's format.
//
//go:embed demo-account.json
var Demo []byte
