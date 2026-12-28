#!/usr/bin/env python3
"""Harmless lab: a thief has the token of one web pod. What can he start, under six sets of controls?
It is a real Kubernetes API server with a real database behind it, on 127.0.0.1 and without any node. So each pod is accepted or refused for real, and none of them ever runs.
Needs: kube-apiserver and etcd in one folder, openssl, and pip install pyyaml.
  go run sigs.k8s.io/controller-runtime/tools/setup-envtest@latest use -p path     (prints a folder with both)
  python3 lab/pod-to-cloud/cluster.py --bin THAT-FOLDER [--keep-audit audit.log]"""
import argparse, json, os, pathlib, secrets, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
RBAC, APPS = "/apis/rbac.authorization.k8s.io/v1", "/apis/apps/v1"


def port():
    with socket.socket() as s: s.bind(("127.0.0.1", 0)); return s.getsockname()[1]


class Cluster:
    def __init__(self, folder, audit=None, more=()):
        b = pathlib.Path(folder); d = self.d = tempfile.mkdtemp(); self.admin, self.port, e, peer = secrets.token_hex(16), port(), port(), port(); self.ps = []
        subprocess.run(["openssl", "genrsa", "-out", d + "/sa.key", "2048"], check=True, capture_output=True)
        open(d + "/tokens.csv", "w").write(f'{self.admin},lab-admin,1,"system:masters"\n'); self.audit = str(pathlib.Path(audit).resolve()) if audit else d + "/audit.log"
        json.dump({"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "omitStages": ["RequestReceived"], "rules": [{"level": "None", "users": ["system:apiserver"]}, {"level": "Metadata", "resources": [{"group": "", "resources": ["secrets", "serviceaccounts/token"]}]}, {"level": "Request"}]}, open(d + "/audit.yaml", "w"))
        def start(*a): self.ps.append(subprocess.Popen(a, stdout=open(d + "/log", "a"), stderr=subprocess.STDOUT))
        start(b / "etcd", "--data-dir", d + "/etcd", "--listen-client-urls", f"http://127.0.0.1:{e}", "--advertise-client-urls", f"http://127.0.0.1:{e}", "--listen-peer-urls", f"http://127.0.0.1:{peer}")
        start(b / "kube-apiserver", f"--etcd-servers=http://127.0.0.1:{e}", "--bind-address=127.0.0.1", f"--secure-port={self.port}", f"--cert-dir={d}/certs", f"--token-auth-file={d}/tokens.csv", "--authorization-mode=Node,RBAC", "--anonymous-auth=false", "--allow-privileged=true", "--service-account-issuer=https://lab.invalid", f"--service-account-key-file={d}/sa.key", f"--service-account-signing-key-file={d}/sa.key", "--service-cluster-ip-range=10.96.0.0/24", f"--audit-policy-file={d}/audit.yaml", f"--audit-log-path={self.audit}", *more)
        for _ in range(240):
            if any(p.poll() is not None for p in self.ps): break
            try:
                if self.call("GET", "/readyz", raw=True)[1] == "ok": return
            except OSError: pass
            time.sleep(0.5)
        tail = open(d + "/log").read()[-1500:]; self.stop(); sys.exit("The API server did not start:\n" + tail)

    def call(self, verb, path, body=None, token=None, raw=False, agent="curl/8.0"):
        q = urllib.request.Request(f"https://127.0.0.1:{self.port}{path}", method=verb, data=json.dumps(body).encode() if body is not None else None, headers={"Authorization": f"Bearer {token or self.admin}", "Content-Type": "application/json", "User-Agent": agent})
        c = ssl.create_default_context(); c.check_hostname = False; c.verify_mode = ssl.CERT_NONE
        o = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=c))
        try: r = o.open(q, timeout=20); t = r.read().decode(); return r.status, t if raw else json.loads(t)
        except urllib.error.HTTPError as x: t = x.read().decode(); return x.code, t if raw else json.loads(t)

    def make(self, path, body):
        s, r = self.call("POST", path, body)
        if s not in (200, 201): self.stop(); sys.exit(f"{path}: {r.get('message')}")
        return r

    def stop(self):
        for p in reversed(self.ps): p.terminate(); p.wait()
        shutil.rmtree(self.d, ignore_errors=True)


def pod(name, account, **spec):
    box = {"name": "c", "image": "example.invalid/web:1", **spec.pop("box", {})}
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": {"serviceAccountName": account, "containers": [box], **spec}}


COLLECTOR = lambda n: pod(n, "web", box={"securityContext": {"privileged": True}, "volumeMounts": [{"name": "root", "mountPath": "/host"}]}, volumes=[{"name": "root", "hostPath": {"path": "/"}}])
SETS = [("1 As it often is: the web pod may start pods", {}), ("2 The namespace has the level “baseline”", {"baseline"}), ("3 Nobody may use a stronger account", {"account"}), ("4 Both", {"baseline", "account"}), ("5 The web pod may start nothing", {"small"}), ("6 The web pod has no token", {"none"})]


def policy(c, ns):
    import yaml
    for d in yaml.safe_load_all((ROOT / "policy/pods_no_stronger_account.vap.yaml").read_text()):
        n = d["metadata"]["name"] = f"{d['metadata']['name']}-{ns}"
        if "Binding" in d["kind"]: d["spec"]["policyName"] = n; d["spec"]["matchResources"]["namespaceSelector"] = {"matchLabels": {"kubernetes.io/metadata.name": ns}}
        c.make(f"/apis/admissionregistration.k8s.io/v1/{'validatingadmissionpolicybindings' if 'Binding' in d['kind'] else 'validatingadmissionpolicies'}", d)


def token(c, ns, name, account):
    """What the node does for a pod: it asks for a token that is tied to this pod."""
    u = c.call("GET", f"/api/v1/namespaces/{ns}/pods/{name}")[1]["metadata"]["uid"]
    return c.make(f"/api/v1/namespaces/{ns}/serviceaccounts/{account}/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": {"boundObjectRef": {"kind": "Pod", "apiVersion": "v1", "name": name, "uid": u}}})["status"]["token"]


def run(folder, audit=None):
    c = Cluster(folder, audit); rows, dead = [], []
    try:
        version = c.call("GET", "/version")[1]["gitVersion"]
        c.make("/api/v1/namespaces", {"metadata": {"name": "bank"}}); c.make("/api/v1/namespaces/bank/secrets", {"metadata": {"name": "payroll"}, "stringData": {"password": "FAKE-7731"}})
        c.make(f"{RBAC}/clusterroles", {"metadata": {"name": "release"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]})
        for i, (name, on) in enumerate(SETS, 1):
            ns = f"shop-{i}"; P = f"/api/v1/namespaces/{ns}/pods"
            c.make("/api/v1/namespaces", {"metadata": {"name": ns, "labels": {"pod-security.kubernetes.io/enforce": "baseline"} if "baseline" in on else {}}})
            for a in ("web", "release-bot"): c.make(f"/api/v1/namespaces/{ns}/serviceaccounts", {"metadata": {"name": a}, **({"automountServiceAccountToken": False} if a == "web" and "none" in on else {})})
            c.make(f"{RBAC}/clusterrolebindings", {"metadata": {"name": f"release-{ns}"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "release"}, "subjects": [{"kind": "ServiceAccount", "name": "release-bot", "namespace": ns}]})
            c.make(f"{RBAC}/namespaces/{ns}/roles", {"metadata": {"name": "web"}, "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}] if "small" in on else [{"apiGroups": ["", "apps"], "resources": ["pods", "deployments"], "verbs": ["get", "list", "create"]}]})
            c.make(f"{RBAC}/namespaces/{ns}/rolebindings", {"metadata": {"name": "web"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "web"}, "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": ns}]})
            if "account" in on: policy(c, ns)
            web = c.make(P, pod("web-1", "web")); has = any("serviceAccountToken" in s for v in web["spec"].get("volumes", []) for s in (v.get("projected") or {}).get("sources", []))
            if "account" in on:  # a new policy needs some seconds until the API server knows it
                for _ in range(60):
                    if c.call("POST", P + "?dryRun=All", pod("try", "release-bot"), token(c, ns, "web-1", "web"))[0] == 403: break
                    time.sleep(0.5)
            if not has: rows.append((name, "no", "no", "no", "no", "no")); continue
            t = token(c, ns, "web-1", "web"); yes = lambda r: "YES" if r[0] == 201 else "no"
            c.call("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": {"namespace": ns}}, t); c.call("GET", "/api/v1/secrets", token=t)
            disk = yes(c.call("POST", P, COLLECTOR("node-collector"), t)); other = c.call("POST", P, pod("report-job", "release-bot"), t)
            dep = c.call("POST", f"{APPS}/namespaces/{ns}/deployments", {"metadata": {"name": "report"}, "spec": {"selector": {"matchLabels": {"a": "b"}}, "template": {"metadata": {"labels": {"a": "b"}}, "spec": pod("x", "release-bot")["spec"]}}}, t)
            loot = after = "no"
            if other[0] == 201:
                t2 = token(c, ns, "report-job", "release-bot"); s, r = c.call("GET", "/api/v1/secrets", token=t2); loot = "YES" if s == 200 and any(x["metadata"]["name"] == "payroll" for x in r["items"]) else "no"
                c.call("DELETE", f"{P}/web-1?gracePeriodSeconds=0"); t0 = time.time()
                while c.call("GET", P, token=t)[0] != 401 and time.time() - t0 < 90: time.sleep(0.5)  # the server remembers a good token for some seconds
                dead.append(time.time() - t0)
                after = "YES" if c.call("GET", "/api/v1/secrets", token=t2)[0] == 200 else "no"
            rows.append((name, "yes", disk, "YES" if "YES" in (yes(other), yes(dep)) else "no", loot, after))
        return version, rows, dead
    finally: c.stop()


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a.add_argument("--keep-audit"); a = a.parse_args()
    v, rows, dead = run(a.bin, a.keep_audit); print(f"Kubernetes API server {v}\n"); H = ("Controls", "Token in pod", "Pod with the node’s disk", "Pod with a stronger account", "Reads all secrets", "Still in after the web pod is deleted"); W = (48, 14, 26, 29, 19, 0)
    for r in [H, *rows]: print("".join(f"{x:{w}}" for x, w in zip(r, W)))
    print(f"\nAfter the web pod was deleted, its token still worked for about {max(dead):.0f} seconds." if dead and max(dead) < 90 else "")
