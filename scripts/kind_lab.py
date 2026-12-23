"""Local E1 lab: a kind cluster with Kubernetes Goat created but never running.

  python scripts/kind_lab.py up      create the cluster, the no-pods guard, Goat's objects and the scanner identity
  python scripts/kind_lab.py down    delete the cluster

Safety (SPEC §16 L3, ADR-0010):
- the cluster is local (API server on 127.0.0.1, no port mappings, no cloud credentials);
- every Goat namespace gets a ResourceQuota of pods: "0" BEFORE Goat's manifests are applied,
  so the API server stores the specs the scanner reads but no vulnerable container starts
  and no Goat image is pulled;
- the scanner identity is a ServiceAccount with list/get only (lab/kubernetes/scanner-rbac.yaml);
  its token is written to .tools/kube/*.kubeconfig (git-ignored, 0600) and never printed;
- the admin kubeconfig is .tools/kube/admin.kubeconfig: the user's ~/.kube/config is not touched.
Needs: python scripts/fetch_lab_tools.py (kind, Kubernetes Goat) and kubectl on PATH.
"""
import json, os, subprocess, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, ".tools")
KIND = os.path.join(TOOLS, "kind", "kind.exe" if os.name == "nt" else "kind")
KUBE = os.path.join(TOOLS, "kube")
ADMIN = os.path.join(KUBE, "admin.kubeconfig")
GOAT = os.path.join(TOOLS, "external", "kubernetes-goat")
NAME = "cspm-lab"
IMAGE = "kindest/node:v1.32.2@sha256:f226345927d7e348497136874b6d207e0b32cc52154ad8323129352923a3142f"
LAB_NAMESPACES = ["default", "secure-middleware", "big-monolith", "kube-system"]
GOAT_NAMESPACES = ["default", "secure-middleware", "big-monolith"]
CONTEXT = "cspm-scanner@" + NAME


def run(*args, capture=False, check=True, stdin=None):
    r = subprocess.run(list(args), check=check, text=True, input=stdin, capture_output=capture)
    return r.stdout if capture else None


def kubectl(*args, **kw):
    return run("kubectl", "--kubeconfig", ADMIN, *args, **kw)


def clusters():
    return (run(KIND, "get", "clusters", capture=True, check=False) or "").split()


def guard():
    """Namespaces and a pods=0 quota before any Goat object exists."""
    for ns in GOAT_NAMESPACES:
        if ns != "default":
            kubectl("create", "namespace", ns, check=False, capture=True)
        quota = {"apiVersion": "v1", "kind": "ResourceQuota",
                 "metadata": {"name": "cspm-no-pods", "namespace": ns, "labels": {"owner": "security"}},
                 "spec": {"hard": {"pods": "0"}}}
        kubectl("apply", "-f", "-", stdin=json.dumps(quota))


def goat():
    labels = json.load(open(os.path.join(ROOT, "lab", "external", "kubernetes-goat", "labels.json"), encoding="utf-8"))
    for f in labels["files"]:
        kubectl("apply", "-f", os.path.join(GOAT, f))


def scanner_identity():
    kubectl("apply", "-f", os.path.join(ROOT, "lab", "kubernetes", "scanner-rbac.yaml"))
    for ns in LAB_NAMESPACES:
        rb = {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
              "metadata": {"name": "cspm-namespaced-reader", "namespace": ns},
              "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cspm-namespaced-reader"},
              "subjects": [{"kind": "ServiceAccount", "name": "cspm-scanner", "namespace": "cspm-system"}]}
        kubectl("apply", "-f", "-", stdin=json.dumps(rb))
    token = kubectl("create", "token", "cspm-scanner", "-n", "cspm-system", "--duration", "24h", capture=True).strip()
    admin = json.loads(kubectl("config", "view", "--raw", "-o", "json", capture=True))
    cluster = admin["clusters"][0]["cluster"]
    for name, server in (("cspm-scanner.kubeconfig", cluster["server"]), ("cspm-scanner-internal.kubeconfig", f"https://{NAME}-control-plane:6443")):
        cfg = {"apiVersion": "v1", "kind": "Config", "current-context": CONTEXT,
               "clusters": [{"name": NAME, "cluster": {"server": server, "certificate-authority-data": cluster["certificate-authority-data"]}}],
               "users": [{"name": "cspm-scanner", "user": {"token": token}}],
               "contexts": [{"name": CONTEXT, "context": {"cluster": NAME, "user": "cspm-scanner"}}]}
        path = os.path.join(KUBE, name)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        print("wrote", os.path.relpath(path, ROOT), "(token not printed)")


def verify():
    sa = "system:serviceaccount:cspm-system:cspm-scanner"
    checks = [("list", "deployments.apps", "default", "yes"), ("list", "pods", "big-monolith", "yes"),
              ("list", "secrets", "default", "no"), ("get", "secrets", "big-monolith", "no"),
              ("list", "configmaps", "default", "no"), ("get", "pods/log", "default", "no"),
              ("create", "pods/exec", "default", "no"), ("delete", "deployments.apps", "default", "no"),
              ("list", "deployments.apps", "cspm-system", "no"), ("list", "clusterroles.rbac.authorization.k8s.io", "", "yes")]
    ok = True
    for verb, res, ns, want in checks:
        args = ["auth", "can-i", verb, res, "--as", sa] + (["-n", ns] if ns else [])
        got = (kubectl(*args, capture=True, check=False) or "").strip()
        ok &= got == want
        print(f"can-i {verb} {res} {ns or '(cluster)'}: {got} (want {want})")
    pods = kubectl("get", "pods", "-A", "--field-selector=metadata.namespace!=kube-system,metadata.namespace!=local-path-storage", "-o", "name", capture=True).split()
    print("pods outside kube-system/local-path-storage:", len(pods))
    ok &= len(pods) == 0
    if not ok:
        sys.exit("lab verification failed")


def up():
    os.makedirs(KUBE, exist_ok=True)
    if NAME not in clusters():
        run(KIND, "create", "cluster", "--name", NAME, "--image", IMAGE, "--config",
            os.path.join(ROOT, "lab", "kubernetes", "kind-config.yaml"), "--kubeconfig", ADMIN, "--wait", "120s")
    else:
        run(KIND, "export", "kubeconfig", "--name", NAME, "--kubeconfig", ADMIN)
    guard()
    goat()
    scanner_identity()
    verify()


def down():
    if NAME in clusters():
        run(KIND, "delete", "cluster", "--name", NAME, "--kubeconfig", ADMIN)


if __name__ == "__main__":
    {"up": up, "down": down, "verify": verify}[sys.argv[1] if len(sys.argv) > 1 else "up"]()
