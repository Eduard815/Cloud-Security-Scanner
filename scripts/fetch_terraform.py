"""Fetch Terraform and the AWS provider for the remediation runner, verified.

Downloads, from releases.hashicorp.com, terraform 1.17.3 for this machine (and for
linux_amd64, the worker image's platform) plus hashicorp/aws 5.80.0, checks every
archive against HashiCorp's SHA256SUMS, unpacks terraform into .tools/terraform/<os>
and lays the provider zips out as a filesystem mirror in .tools/tf-mirror. Archives
already present with the right checksum are not downloaded again. The SHA256SUMS
files come over HTTPS; their GPG signatures are not checked here.

Run: python scripts/fetch_terraform.py
Then: CSPM_TF_PROVIDER_MIRROR=.tools/tf-mirror (CLI, tests) and, for Compose,
CSPM_TF_MIRROR_DIR=<absolute path of .tools/tf-mirror>. Versions match ADR-0006.
"""
import hashlib
import os
import platform
import sys
import urllib.request
import zipfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, ".tools")
DL = os.path.join(TOOLS, "dl")
MIRROR = os.path.join(TOOLS, "tf-mirror", "registry.terraform.io", "hashicorp", "aws")
BASE = "https://releases.hashicorp.com"
TERRAFORM, PROVIDER = "1.17.3", "5.80.0"


def host_target():
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}[platform.system()]
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    return f"{system}_{arch}"


def fetch(url, dest):
    if not os.path.exists(dest):
        print("download", url)
        with urllib.request.urlopen(url, timeout=300) as r, open(dest + ".part", "wb") as f:  # noqa: S310 (fixed https URL)
            while chunk := r.read(1 << 20):
                f.write(chunk)
        os.replace(dest + ".part", dest)
    return dest


def sums(url, name):
    with open(fetch(url, os.path.join(DL, name)), encoding="utf-8") as f:
        return {line.split()[1]: line.split()[0] for line in f if line.strip()}


def verified(url, expected):
    path = fetch(url, os.path.join(DL, url.rsplit("/", 1)[1]))
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() != expected:
        os.remove(path)
        sys.exit(f"checksum mismatch for {os.path.basename(path)}: removed, run again")
    print("verified", os.path.basename(path))
    return path


def main():
    os.makedirs(DL, exist_ok=True)
    os.makedirs(MIRROR, exist_ok=True)
    targets = sorted({host_target(), "linux_amd64"})
    tf_sums = sums(f"{BASE}/terraform/{TERRAFORM}/terraform_{TERRAFORM}_SHA256SUMS", f"terraform_{TERRAFORM}_SHA256SUMS")
    pv_sums = sums(f"{BASE}/terraform-provider-aws/{PROVIDER}/terraform-provider-aws_{PROVIDER}_SHA256SUMS",
                   f"terraform-provider-aws_{PROVIDER}_SHA256SUMS")
    for t in targets:
        name = f"terraform_{TERRAFORM}_{t}.zip"
        z = verified(f"{BASE}/terraform/{TERRAFORM}/{name}", tf_sums[name])
        out = os.path.join(TOOLS, "terraform", t.split("_")[0])
        zipfile.ZipFile(z).extractall(out)
        if not t.startswith("windows"):
            os.chmod(os.path.join(out, "terraform"), 0o755)
        name = f"terraform-provider-aws_{PROVIDER}_{t}.zip"
        mirrored = os.path.join(MIRROR, name)
        if os.path.exists(mirrored):  # already laid out: check it in place
            h = hashlib.sha256(open(mirrored, "rb").read()).hexdigest()
            if h != pv_sums[name]:
                sys.exit(f"checksum mismatch for the mirrored {name}")
            print("verified", name, "(mirror)")
            continue
        os.replace(verified(f"{BASE}/terraform-provider-aws/{PROVIDER}/{name}", pv_sums[name]), mirrored)
    print("terraform:", os.path.join(TOOLS, "terraform", host_target().split("_")[0]))
    print("mirror:   ", os.path.join(TOOLS, "tf-mirror"))


if __name__ == "__main__":
    main()
