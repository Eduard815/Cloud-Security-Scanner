"""Lab git repository for remediation (lab level L0): the Terraform code of
lab/terraform/offline-only/golden-web as a git repository with one commit, so the
worker can open a worktree at a known base commit and propose a patch.

The commit is deterministic (fixed identity and dates, LF content), so its SHA is
the same on every machine. Default output: infra/compose/repos/golden-web, under
the directory the Compose worker mounts at /repos (gitignored). An existing output
is replaced only if it is a repository made by this script.

Run: python lab/generate/make_lab_repo.py [--out DIR]   (prints the commit SHA)
"""
import argparse
import os
import shutil
import stat
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SRC = os.path.join(ROOT, "lab", "terraform", "offline-only", "golden-web")
DEFAULT_OUT = os.path.join(ROOT, "infra", "compose", "repos", "golden-web")
MESSAGE = "lab: golden-web Terraform for remediation tests"
WHEN = "2026-11-30T00:00:00+00:00"
IDENTITY = {
    "GIT_AUTHOR_NAME": "cspm lab", "GIT_AUTHOR_EMAIL": "lab@example.invalid", "GIT_AUTHOR_DATE": WHEN,
    "GIT_COMMITTER_NAME": "cspm lab", "GIT_COMMITTER_EMAIL": "lab@example.invalid", "GIT_COMMITTER_DATE": WHEN,
    # Ignore the user's git configuration (hooks, signing, autocrlf, templates).
    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
}


def git(repo, *args):
    env = dict(os.environ, **IDENTITY)
    r = subprocess.run(["git", "-C", repo, *args], env=env, capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"git {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout.strip()


def made_by_us(path):
    if not os.path.isdir(os.path.join(path, ".git")):
        return False
    r = subprocess.run(["git", "-C", path, "log", "-1", "--format=%s"], capture_output=True, text=True,
                       env=dict(os.environ, **IDENTITY))
    return r.returncode == 0 and r.stdout.strip() == MESSAGE


def remove(path):
    def force(func, p, *_):  # git objects are read-only on Windows
        os.chmod(p, stat.S_IWRITE)
        func(p)
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=force)
    else:
        shutil.rmtree(path, onerror=force)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=DEFAULT_OUT)
    out = os.path.abspath(ap.parse_args().out)
    if os.path.exists(out):
        if not made_by_us(out):
            sys.exit(f"{out} exists and is not a lab repository made by this script; refusing to replace it")
        remove(out)
    for base, dirs, files in os.walk(SRC):
        dirs.sort()
        for name in sorted(files):
            src = os.path.join(base, name)
            dst = os.path.join(out, os.path.relpath(src, SRC))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(src, "rb") as f:
                data = f.read().replace(b"\r\n", b"\n")
            with open(dst, "wb") as f:
                f.write(data)
    git(out, "init", "-q", "-b", "main")
    git(out, "config", "core.autocrlf", "false")
    git(out, "add", "-A")
    git(out, "-c", "commit.gpgsign=false", "commit", "-q", "--no-verify", "-m", MESSAGE)
    print(git(out, "rev-parse", "HEAD"))


if __name__ == "__main__":
    main()
