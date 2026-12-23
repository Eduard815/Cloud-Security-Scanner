package iampolicy

import (
	"net/netip"
	"strings"
)

// restrictingKeys are condition keys that, with fixed values, limit who can use
// a statement whose principal is "*" (the S3 User Guide's "The meaning of
// public", which IAM Access Analyzer applies to other resource policies too).
var restrictingKeys = map[string]bool{
	"aws:sourcearn": true, "aws:sourcevpc": true, "aws:sourcevpce": true, "aws:sourceaccount": true,
	"aws:sourceowner": true, "aws:principalorgid": true, "aws:principalorgpaths": true, "aws:principalaccount": true,
	"aws:principalarn": true, "aws:userid": true, "aws:sourceip": true, "aws:sourceorgid": true, "aws:sourceorgpaths": true,
	"kms:calleraccount": true, "kms:viaservice": true, "s3:dataaccesspointaccount": true, "s3:dataaccesspointarn": true,
	"lambda:eventsourcetoken": true,
}

// neutralKeys are condition keys that do not limit who the principal is.
var neutralKeys = map[string]bool{"aws:securetransport": true, "lambda:functionurlauthtype": true}

var restrictingOps = map[string]bool{
	"StringEquals": true, "StringEqualsIgnoreCase": true, "StringLike": true, "ArnEquals": true, "ArnLike": true, "IpAddress": true,
}

// PublicPolicy reports whether a resource-based policy allows anyone: an Allow
// statement whose principal is "*" (or NotPrincipal) is public unless one of
// its conditions fixes a restricting key to values without a bare wildcard
// (or a source IP range other than the whole Internet). determinable is false
// when such a statement has only conditions whose effect is not modelled.
func PublicPolicy(doc map[string]any) (public, determinable bool) {
	determinable = true
	for _, s := range Statements(doc) {
		if s.Effect != "Allow" || (!s.AnyPrincipal && len(s.NotPrincipals) == 0) {
			continue
		}
		switch restriction(s.Conditions) {
		case False:
			return true, true
		case Unknown:
			determinable = false
		}
	}
	if !determinable {
		return false, false
	}
	return false, true
}

// restriction: True when the conditions restrict the principal, False when
// they do not, Unknown when a condition's effect is not modelled.
func restriction(cs []Condition) Tri {
	out := False
	for _, c := range cs {
		k := strings.ToLower(c.Key)
		op := strings.TrimSuffix(c.Operator, "IfExists")
		set := ""
		if i := strings.Index(op, ":"); i >= 0 {
			set, op = op[:i], op[i+1:]
		}
		switch {
		case neutralKeys[k]:
			continue
		case set == "ForAllValues" || (strings.HasSuffix(c.Operator, "IfExists") && restrictingKeys[k]):
			// true when the key is absent, as for an anonymous caller: restricts nothing
			continue
		case restrictingKeys[k] && restrictingOps[op]:
			if fixed(k, c.Values) {
				return True
			}
			// a bare wildcard or the whole Internet restricts nothing
		default:
			out = Unknown
		}
	}
	return out
}

func fixed(key string, vals []string) bool {
	if len(vals) == 0 {
		return false
	}
	for _, v := range vals {
		if v == "*" || strings.Contains(v, "${") {
			return false
		}
		if key == "aws:sourceip" {
			p, err := netip.ParsePrefix(v)
			if err == nil && p.Bits() == 0 {
				return false
			}
		}
		if key == "aws:sourcearn" || key == "aws:principalarn" {
			// an account wildcard leaves the principal open
			if parts := strings.SplitN(v, ":", 6); len(parts) == 6 && strings.ContainsAny(parts[4], "*?") {
				return false
			}
		}
	}
	return true
}
