package remediate

import (
	"fmt"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/hashicorp/hcl/v2/hclwrite"
	"github.com/zclconf/go-cty/cty"
)

// Template rewrites HCL for one policy. It never touches providers, backends,
// modules from external sources, workflows or files outside the allow list.
type Template struct {
	ID       string
	PolicyID string
	Title    string
	Impact   string
	// apply edits the files of the module that contains the bucket. It returns
	// errManual when the change cannot be made safely (non-constant values).
	apply func(m *module, bucket string) error
}

// Templates available in V (SPEC §12).
var Templates = map[string]Template{
	"s3-block-public-access": {
		ID: "s3-block-public-access", PolicyID: "S3-01", Title: "Enable all four S3 Block Public Access settings on the bucket",
		Impact: "Public ACLs and public bucket policies stop granting access. Only for buckets declared private.",
		apply:  applyBPA,
	},
	"s3-versioning": {
		ID: "s3-versioning", PolicyID: "S3-04", Title: "Enable S3 versioning on the bucket",
		Impact: "New object versions are retained; storage cost grows with overwrites and deletes.",
		apply:  applyVersioning,
	},
}

var bpaFlags = []string{"block_public_acls", "ignore_public_acls", "block_public_policy", "restrict_public_buckets"}

// errManual means: offer a manual recommendation only.
type errManual struct{ reason string }

func (e errManual) Error() string { return "manual remediation required: " + e.reason }

// module is the set of parsed .tf files of one directory.
type module struct {
	files map[string]*hclwrite.File // relative path -> file
	order []string
}

func (m *module) resources(typ string) []located {
	var out []located
	for _, p := range m.order {
		for _, b := range m.files[p].Body().Blocks() {
			if b.Type() == "resource" && len(b.Labels()) == 2 && b.Labels()[0] == typ {
				out = append(out, located{path: p, block: b})
			}
		}
	}
	return out
}

type located struct {
	path  string
	block *hclwrite.Block
}

// refersTo reports whether attribute attr of b references resource typ.name.
func refersTo(b *hclwrite.Block, attr, typ, name string) bool {
	a := b.Body().GetAttribute(attr)
	if a == nil {
		return false
	}
	src := strings.TrimSpace(string(a.Expr().BuildTokens(nil).Bytes()))
	return src == typ+"."+name+".id" || src == typ+"."+name+".bucket" || src == typ+"."+name+".arn" ||
		strings.HasPrefix(src, typ+"."+name+"[") || src == typ+"."+name
}

// constant reports whether an attribute is absent or a literal (bool, number, quoted string).
func constant(a *hclwrite.Attribute) bool {
	if a == nil {
		return true
	}
	src := a.Expr().BuildTokens(nil).Bytes()
	expr, diags := hclsyntax.ParseExpression(src, "x.tf", hcl.InitialPos)
	if diags.HasErrors() {
		return false
	}
	// A literal evaluates without an evaluation context; variables and function calls do not.
	_, vdiags := expr.Value(nil)
	return len(expr.Variables()) == 0 && !vdiags.HasErrors()
}

func (m *module) bucketBlock(name string) (located, error) {
	for _, r := range m.resources("aws_s3_bucket") {
		if r.block.Labels()[1] == name {
			return r, nil
		}
	}
	return located{}, fmt.Errorf("resource aws_s3_bucket.%s not found in the allowed files", name)
}

func uniqueName(m *module, typ, base string) string {
	name := base
	for i := 1; ; i++ {
		taken := false
		for _, r := range m.resources(typ) {
			if r.block.Labels()[1] == name {
				taken = true
			}
		}
		if !taken {
			return name
		}
		name = fmt.Sprintf("%s_cspm%d", base, i)
	}
}

func bucketRef(name string) hcl.Traversal {
	return hcl.Traversal{hcl.TraverseRoot{Name: "aws_s3_bucket"}, hcl.TraverseAttr{Name: name}, hcl.TraverseAttr{Name: "id"}}
}

func applyBPA(m *module, bucket string) error {
	bb, err := m.bucketBlock(bucket)
	if err != nil {
		return err
	}
	for _, r := range m.resources("aws_s3_bucket_public_access_block") {
		if !refersTo(r.block, "bucket", "aws_s3_bucket", bucket) {
			continue
		}
		body := r.block.Body()
		for _, f := range bpaFlags {
			if !constant(body.GetAttribute(f)) {
				return errManual{"Block Public Access value of " + f + " is not a constant"}
			}
		}
		for _, f := range bpaFlags {
			body.SetAttributeValue(f, cty.True)
		}
		return nil
	}
	name := uniqueName(m, "aws_s3_bucket_public_access_block", bucket)
	f := m.files[bb.path]
	f.Body().AppendNewline()
	blk := f.Body().AppendNewBlock("resource", []string{"aws_s3_bucket_public_access_block", name})
	blk.Body().SetAttributeTraversal("bucket", bucketRef(bucket))
	blk.Body().AppendNewline()
	for _, fl := range bpaFlags {
		blk.Body().SetAttributeValue(fl, cty.True)
	}
	return nil
}

func applyVersioning(m *module, bucket string) error {
	bb, err := m.bucketBlock(bucket)
	if err != nil {
		return err
	}
	for _, r := range m.resources("aws_s3_bucket_versioning") {
		if !refersTo(r.block, "bucket", "aws_s3_bucket", bucket) {
			continue
		}
		vc := r.block.Body().FirstMatchingBlock("versioning_configuration", nil)
		if vc == nil {
			vc = r.block.Body().AppendNewBlock("versioning_configuration", nil)
		}
		if !constant(vc.Body().GetAttribute("status")) {
			return errManual{"versioning status is not a constant"}
		}
		vc.Body().SetAttributeValue("status", cty.StringVal("Enabled"))
		return nil
	}
	// Provider v3 inline block on the bucket.
	if inline := bb.block.Body().FirstMatchingBlock("versioning", nil); inline != nil {
		if !constant(inline.Body().GetAttribute("enabled")) {
			return errManual{"inline versioning.enabled is not a constant"}
		}
		inline.Body().SetAttributeValue("enabled", cty.True)
		return nil
	}
	name := uniqueName(m, "aws_s3_bucket_versioning", bucket)
	f := m.files[bb.path]
	f.Body().AppendNewline()
	blk := f.Body().AppendNewBlock("resource", []string{"aws_s3_bucket_versioning", name})
	blk.Body().SetAttributeTraversal("bucket", bucketRef(bucket))
	blk.Body().AppendNewline()
	vc := blk.Body().AppendNewBlock("versioning_configuration", nil)
	vc.Body().SetAttributeValue("status", cty.StringVal("Enabled"))
	return nil
}
