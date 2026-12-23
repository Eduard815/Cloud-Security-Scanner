"""Fetch the E1 lab tools, pinned and verified (ADR-0006, ADR-0010).

- kind v0.27.0 (its default node image, kindest/node:v1.32.2@sha256:f2263459..., is
  what the lab cluster uses), checked against the release's .sha256sum file;
- Kubescape v4.0.21, used only as a comparison baseline, checked against the
  release's checksums.sha256 (its cosign signature is not verified here);
- Kubernetes Goat at commit 723a0db478f050d173d23b4ce5044b65bce0bdd0 (a shallow git
  fetch of exactly that commit; git verifies the object hashes);
- independent evaluation sources (2026-12-15), same way:
  kubescape/regolibrary at 63c927ff (Kubescape's own test cases per control),
  bridgecrewio/checkov at cff67cf3 = release 3.4.15 (only its Terraform check tests,
  sparse checkout), bridgecrewio/terragoat at 729f8da6;
- the Checkov CLI 3.4.15 from PyPI into a private virtual environment (.tools/checkov-venv),
  used only as a comparison baseline.

Everything lands in .tools/ (git-ignored). Files already present with the right
checksum are not downloaded again. Nothing here is executed or deployed.

Run: python scripts/fetch_lab_tools.py
"""
import hashlib
import os
import platform
import subprocess
import sys
import tarfile
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, ".tools")
DL = os.path.join(TOOLS, "dl")
KIND = "v0.27.0"
KUBESCAPE = "4.0.21"
GOAT_REPO = "https://github.com/madhuakula/kubernetes-goat.git"
GOAT_COMMIT = "723a0db478f050d173d23b4ce5044b65bce0bdd0"
REPOS = {
    "regolibrary": ("https://github.com/kubescape/regolibrary.git", "63c927ff451b1ef579a3d028beaa2a8f6dad094f", None),
    "checkov-tests": ("https://github.com/bridgecrewio/checkov.git", "cff67cf32c09a4d481a096b2b8e0d3ac8ef04f50",
                      ["tests/terraform/checks/resource/aws", "checkov/terraform/checks/resource/aws"]),
    "terragoat": ("https://github.com/bridgecrewio/terragoat.git", "729f8da62c6a85ce4af5ad3d123de97776d954c4", None),
}
CHECKOV = "3.4.15"


def osarch():
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}[platform.system()]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
    return system, arch


def fetch(url, dest):
    if not os.path.exists(dest):
        print("download", url)
        with urllib.request.urlopen(url, timeout=600) as r, open(dest + ".part", "wb") as f:  # noqa: S310 (fixed https URL)
            while chunk := r.read(1 << 20):
                f.write(chunk)
        os.replace(dest + ".part", dest)
    return dest


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(path, expected):
    got = sha256(path)
    if got != expected:
        os.remove(path)
        sys.exit(f"checksum mismatch for {os.path.basename(path)}: removed, run again")
    print("verified", os.path.basename(path), got[:16])


def kind():
    system, arch = osarch()
    name = f"kind-{system}-{arch}"
    base = f"https://github.com/kubernetes-sigs/kind/releases/download/{KIND}/"
    sumfile = fetch(base + name + ".sha256sum", os.path.join(DL, f"{name}-{KIND}.sha256sum"))
    with open(sumfile, encoding="utf-8") as f:
        expected = f.read().split()[0]
    path = fetch(base + name, os.path.join(DL, f"{name}-{KIND}"))
    check(path, expected)
    out = os.path.join(TOOLS, "kind", "kind.exe" if system == "windows" else "kind")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(path, "rb") as src, open(out, "wb") as dst:
        dst.write(src.read())
    os.chmod(out, 0o755)
    print("kind ->", os.path.relpath(out, ROOT))


def kubescape():
    system, arch = osarch()
    name = f"kubescape_{KUBESCAPE}_{system}_{arch}.tar.gz"
    base = f"https://github.com/kubescape/kubescape/releases/download/v{KUBESCAPE}/"
    sumfile = fetch(base + "checksums.sha256", os.path.join(DL, f"kubescape-{KUBESCAPE}-checksums.sha256"))
    with open(sumfile, encoding="utf-8") as f:
        sums = {line.split()[1].lstrip("*"): line.split()[0] for line in f if line.strip()}
    if name not in sums:
        sys.exit(f"{name} not listed in checksums.sha256")
    path = fetch(base + name, os.path.join(DL, name))
    check(path, sums[name])
    out = os.path.join(TOOLS, "kubescape")
    os.makedirs(out, exist_ok=True)
    with tarfile.open(path) as t:
        for m in t.getmembers():
            base_name = os.path.basename(m.name)
            if m.isfile() and base_name.startswith("kubescape"):
                m.name = base_name  # flatten; never follow paths from the archive
                t.extract(m, out, filter="data")
                print("kubescape ->", os.path.relpath(os.path.join(out, base_name), ROOT))


def goat():
    dest = os.path.join(TOOLS, "external", "kubernetes-goat")
    git = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false", "-C", dest]
    if not os.path.isdir(os.path.join(dest, ".git")):
        os.makedirs(dest, exist_ok=True)
        subprocess.run(["git", "init", "-q", dest], check=True)
        subprocess.run(git + ["remote", "add", "origin", GOAT_REPO], check=True)
    subprocess.run(git + ["fetch", "-q", "--depth", "1", "origin", GOAT_COMMIT], check=True)
    subprocess.run(git + ["checkout", "-q", "--detach", GOAT_COMMIT], check=True)
    head = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != GOAT_COMMIT:
        sys.exit("kubernetes-goat checkout is not the pinned commit")
    print("kubernetes-goat ->", os.path.relpath(dest, ROOT), head[:12])


def pinned_repo(name):
    url, commit, sparse = REPOS[name]
    dest = os.path.join(TOOLS, "external", name)
    git = ["git", "-c", "core.hooksPath=" + os.devnull, "-c", "core.autocrlf=false", "-C", dest]
    if not os.path.isdir(os.path.join(dest, ".git")):
        os.makedirs(dest, exist_ok=True)
        subprocess.run(["git", "init", "-q", dest], check=True)
        subprocess.run(git + ["remote", "add", "origin", url], check=True)
        if sparse:
            subprocess.run(git + ["sparse-checkout", "set", "--no-cone"] + sparse, check=True)
    subprocess.run(git + ["fetch", "-q", "--depth", "1", "--filter=blob:none" if sparse else "--no-tags", "origin", commit], check=True)
    subprocess.run(git + ["checkout", "-q", "--detach", commit], check=True)
    head = subprocess.run(git + ["rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if head != commit:
        sys.exit(name + " checkout is not the pinned commit")
    print(name, "->", os.path.relpath(dest, ROOT), head[:12])


def checkov():
    venv = os.path.join(TOOLS, "checkov-venv")
    py = os.path.join(venv, "Scripts" if os.name == "nt" else "bin", "python")
    if not os.path.exists(py):
        subprocess.run([sys.executable, "-m", "venv", venv], check=True)
    subprocess.run([py, "-m", "pip", "install", "--disable-pip-version-check", "-q", f"checkov=={CHECKOV}"], check=True)
    out = subprocess.run([py, "-m", "checkov.main", "--version"], check=True, capture_output=True, text=True).stdout.strip()
    print("checkov ->", os.path.relpath(venv, ROOT), out)


if __name__ == "__main__":
    os.makedirs(DL, exist_ok=True)
    which = sys.argv[1:] or ["kind", "kubescape", "goat"]
    steps = {"kind": kind, "kubescape": kubescape, "goat": goat, "checkov": checkov}
    for w in which:
        steps[w]() if w in steps else pinned_repo(w)
