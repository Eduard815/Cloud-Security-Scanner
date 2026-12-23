"""Static Terraform plan from HCL, for test fixtures that `terraform plan` cannot run.

Checkov's example directories are parsed by Checkov but are not valid for a real plan
(missing required arguments, references to undeclared resources, removed arguments).
This writes what `terraform show -json` would contain for their *literal* values:
every managed resource with action "create"; a value that is an expression (a
reference, a function, an interpolation) is marked unknown, as terraform marks a
value known only after apply; references are kept in `configuration` so the importer
can link resources. No provider schema is used: optional attributes left out of the
code are simply absent (cspm reads absent as UNKNOWN, never as false).

Needs python-hcl2 (installed with Checkov in .tools/checkov-venv).
Run: .tools/checkov-venv/Scripts/python benchmarks/hcl_to_plan.py <dir> <out.json>
"""
import glob, json, os, re, sys

import hcl2

REF = re.compile(r"\b((?:data\.)?aws_[a-z0-9_]+)\.([A-Za-z0-9_-]+)(?:\.([A-Za-z0-9_]+))?")
META = {"count", "for_each", "depends_on", "provider", "lifecycle", "provisioner", "connection", "dynamic"}


def unwrap(v):
    return v[0] if isinstance(v, list) and len(v) == 1 and not isinstance(v[0], dict) else v


def is_block(v):
    """A nested block: a list of bodies whose attribute values are wrapped in lists."""
    return isinstance(v, list) and v and all(isinstance(b, dict) for b in v) and \
        all(isinstance(x, list) or isinstance(x, dict) for b in v for k, x in b.items() if not k.startswith("__"))


def refs(s):
    out = set()
    for m in REF.finditer(s):
        t, n, a = m.group(1), m.group(2), m.group(3)
        out.add(f"{t}.{n}")
        if a:
            out.add(f"{t}.{n}.{a}")
    return sorted(out)


def convert(body, top=True):
    """(values, after_unknown, expressions) of one resource or block body. Meta-arguments
    exist only at the top level: a nested block may be named `provider` (EKS encryption_config)."""
    values, unknown, exprs = {}, {}, {}
    for k, raw in body.items():
        if k.startswith("__") or (top and k in META):
            continue
        if is_block(raw):
            vs, us, es = [], [], []
            for b in raw:
                v, u, e = convert(b, top=False)
                vs.append(v)
                us.append(u)
                es.append(e)
            values[k], unknown[k], exprs[k] = vs, us, es
            continue
        v = unwrap(raw)
        text = json.dumps(v)
        if "${" in text:
            unknown[k] = True
            exprs[k] = {"references": refs(text)}
        else:
            values[k] = v
            exprs[k] = {"constant_value": v}
    return values, unknown, exprs


def main(src, out):
    resources, changes, config = [], [], []
    for f in sorted(glob.glob(os.path.join(src, "*.tf"))):
        with open(f, encoding="utf-8") as fh:
            doc = hcl2.load(fh)
        for block in doc.get("resource", []):
            for rtype, named in block.items():
                for name, body in named.items():
                    values, unknown, exprs = convert(body)
                    addr = f"{rtype}.{name}"
                    resources.append({"address": addr, "mode": "managed", "type": rtype, "name": name,
                                      "provider_name": "registry.terraform.io/hashicorp/aws", "schema_version": 0, "values": values})
                    changes.append({"address": addr, "mode": "managed", "type": rtype, "name": name,
                                    "provider_name": "registry.terraform.io/hashicorp/aws",
                                    "change": {"actions": ["create"], "before": None, "after": values, "after_unknown": unknown,
                                               "before_sensitive": False, "after_sensitive": {}}})
                    config.append({"address": addr, "mode": "managed", "type": rtype, "name": name,
                                   "provider_config_key": "aws", "expressions": exprs, "schema_version": 0})
    plan = {"format_version": "1.2", "terraform_version": "1.17.3",
            "planned_values": {"root_module": {"resources": resources}}, "resource_changes": changes,
            "configuration": {"provider_config": {"aws": {"name": "aws", "full_name": "registry.terraform.io/hashicorp/aws",
                                                          "expressions": {"region": {"constant_value": "eu-central-1"}}}},
                              "root_module": {"resources": config}}}
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
