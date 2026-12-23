"""Real Terraform plan of the lab (lab level L1): `terraform plan` of
lab/terraform/offline-only/golden-web, offline, written as
lab/fixtures/terraform/golden-web.real.plan.json.

It runs the way the remediation runner does: providers only from a local mirror
(nothing downloaded), fake static credentials (no real ones are looked up), no
backend, and a placeholder for the one sensitive input (db_password), which the
importer drops. The timestamp is fixed and relevant_attributes sorted, so the file is reproducible.
Nothing is ever applied.

Needs terraform 1.17.3 on PATH (or TERRAFORM) and CSPM_TF_PROVIDER_MIRROR pointing to
a filesystem mirror with hashicorp/aws 5.80.0 (TF_PLUGIN_CACHE_DIR optional).
Run: python lab/generate/make_real_plan.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "lab", "terraform", "offline-only", "golden-web")
OUT = os.path.join(ROOT, "lab", "fixtures", "terraform", "golden-web.real.plan.json")
PLACEHOLDER = "cspm-placeholder-for-a-sensitive-input"  # internal/remediate.SensitivePlaceholder
TIMESTAMP = "2026-12-01T09:00:00Z"


def main():
    tf = os.environ.get("TERRAFORM") or shutil.which("terraform")
    mirror = os.environ.get("CSPM_TF_PROVIDER_MIRROR")
    if not tf or not mirror:
        sys.exit("terraform on PATH and CSPM_TF_PROVIDER_MIRROR are required")
    with tempfile.TemporaryDirectory(prefix="cspm-real-plan-") as tmp:
        mod = os.path.join(tmp, "module")
        shutil.copytree(SRC, mod, ignore=shutil.ignore_patterns(".terraform*"))
        rc = os.path.join(tmp, "terraform.rc")
        with open(rc, "w", encoding="utf-8") as f:
            f.write('provider_installation {\n  filesystem_mirror {\n    path = "%s"\n  }\n}\n' % mirror.replace("\\", "/"))
        env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "TF_IN_AUTOMATION": "1", "CHECKPOINT_DISABLE": "1",
               "TF_CLI_CONFIG_FILE": rc, "AWS_ACCESS_KEY_ID": "cspm-runner-not-a-key",
               "AWS_SECRET_ACCESS_KEY": "cspm-runner-not-a-secret", "AWS_EC2_METADATA_DISABLED": "true",
               "TF_VAR_db_password": PLACEHOLDER}
        for k in ("TF_PLUGIN_CACHE_DIR", "SYSTEMROOT", "TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "USERPROFILE"):
            if os.environ.get(k):
                env[k] = os.environ[k]
        if env.get("TF_PLUGIN_CACHE_DIR"):
            env["TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE"] = "true"

        def run(*args, capture=False):
            r = subprocess.run([tf, *args], cwd=mod, env=env, capture_output=True, text=True)
            if r.returncode != 0:
                sys.exit(f"terraform {args[0]} failed:\n{r.stdout}\n{r.stderr}")
            return r.stdout

        run("init", "-backend=false", "-input=false", "-no-color")
        run("plan", "-input=false", "-lock=false", "-refresh=false", "-no-color", "-out=tfplan")
        plan = json.loads(run("show", "-json", "tfplan"))
    plan["timestamp"] = TIMESTAMP
    # terraform emits relevant_attributes in map order; sort it for a reproducible file
    plan["relevant_attributes"] = sorted(plan.get("relevant_attributes", []), key=lambda a: json.dumps(a, sort_keys=True))
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(plan, f, indent=1, sort_keys=True)
        f.write("\n")
    print(OUT, plan.get("terraform_version"), len(plan.get("resource_changes", [])), "resource changes")


if __name__ == "__main__":
    main()
