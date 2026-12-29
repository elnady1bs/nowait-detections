#!/usr/bin/env python3
"""Records the evidence for cases 23, 24, 25, 27, 28, 29 and 30 with a real Kubernetes API server on 127.0.0.1. There is no node and no controller, so no pod ever starts.

  python3 catch/record_kubernetes.py --bin FOLDER [23 24 ...]      the folder with kube-apiserver and etcd, see lab/pod-to-cloud/cluster.py

Each visitor uses its own loopback address, and we write a fitting address in its place: pods 10.244.x.x, nodes 10.0.0.x, everybody else from the ranges for documentation.
People, names, images and secrets are invented. The name of a tool in userAgent is written by us, because the caller can write anything there."""
import argparse, http.client, http.server, importlib.util, json, pathlib, ssl, subprocess, sys, tempfile, threading, time
HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parent
s = importlib.util.spec_from_file_location("cluster", ROOT / "lab/pod-to-cloud/cluster.py"); lab = importlib.util.module_from_spec(s); s.loader.exec_module(lab)
CORE, RBAC, HOOK = "/api/v1", lab.RBAC, "/apis/admissionregistration.k8s.io/v1"
WHERE = {"127.10.1.7": "10.244.1.7", "127.10.1.8": "10.244.1.8", "127.10.1.20": "10.244.1.20", "127.10.2.9": "10.244.2.9", "127.20.0.11": "10.0.0.11", "127.30.0.5": "198.51.100.5", "127.30.0.77": "198.51.100.77", "127.30.0.10": "203.0.113.10", "127.30.0.200": "203.0.113.200"}
WEB, WEB2, TOOL, OTHER, NODE, OFFICE, HOME, CI, SCAN = WHERE
RIGHTS = lambda verbs, res, groups=("",): {"apiGroups": list(groups), "resources": list(res), "verbs": list(verbs)}
LOOKS = [RIGHTS(["get", "list"], ["pods", "configmaps"]), RIGHTS(["get", "list"], ["deployments"], ["apps"])]  # the role view is empty here, because no controller fills it
BOX = lambda image, **k: {"name": "c", "image": image, **k}


class Lab:
    def __init__(self, folder, auth=None):
        self.tmp = tempfile.mkdtemp(); self.audit = self.tmp + "/audit.log"; self.tok = {"sara": "token-sara", "mona": "token-mona"}; self.rows = {}
        open(self.tmp + "/people.csv", "w").write('token-lab,lab-admin,1,"system:masters"\ntoken-sara,sara@example.com,2,"system:masters"\ntoken-mona,mona@example.com,3,"developers"\n')
        dump, popen, hexa = lab.json.dump, lab.subprocess.Popen, lab.secrets.token_hex
        rules = [{"level": "None", "users": ["system:apiserver"]}, {"level": "RequestResponse", "resources": [{"group": "rbac.authorization.k8s.io"}, {"group": "admissionregistration.k8s.io"}, {"group": "batch"}, {"group": "apps"}]}, {"level": "Request", "resources": [{"group": "authorization.k8s.io"}, {"group": "", "resources": ["pods"]}]}, {"level": "Metadata"}]
        lab.json.dump = lambda o, f, *a, **k: dump({**o, "rules": rules} if isinstance(o, dict) and o.get("kind") == "Policy" else o, f, *a, **k)
        lab.subprocess.Popen = lambda a, **k: popen([x for x in a if not (auth and str(x).startswith("--anonymous-auth"))], **k); lab.secrets.token_hex = lambda n: "token-lab"
        more = [f"--token-auth-file={self.tmp}/people.csv"]
        if auth: open(self.tmp + "/auth.json", "w").write(json.dumps(auth)); more += [f"--authentication-config={self.tmp}/auth.json"]
        else: more += ["--anonymous-auth=true"]
        try: self.c = lab.Cluster(folder, self.audit, more)
        finally: lab.json.dump, lab.subprocess.Popen, lab.secrets.token_hex = dump, popen, hexa
        self.version = self.c.call("GET", "/version")[1]["gitVersion"]; self.role("everything-in-batch", [RIGHTS(["*"], ["*"], ["batch", "apps"])])

    def ns(self, *names):
        for n in names: self.c.make(CORE + "/namespaces", {"metadata": {"name": n}}); self.c.make(f"{CORE}/namespaces/{n}/serviceaccounts", {"metadata": {"name": "default"}})

    def role(self, name, rules): self.c.make(RBAC + "/clusterroles", {"metadata": {"name": name}, "rules": rules})

    def bind(self, role, *who, ns=None):
        sub = [{"kind": "ServiceAccount", "namespace": w.split(":")[0], "name": w.split(":")[1]} if ":" in w and not w.startswith("system") else {"kind": "Group" if w.startswith("system") else "User", "apiGroup": "rbac.authorization.k8s.io", "name": w} for w in who]
        self.c.make(f"{RBAC}/namespaces/{ns}/rolebindings" if ns else RBAC + "/clusterrolebindings", {"metadata": {"name": f"{role}-{len(self.tok)}-{time.time_ns()}"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role}, "subjects": sub})

    def account(self, who, pod=None):
        ns, n = who.split(":")
        if self.c.call("GET", f"{CORE}/namespaces/{ns}/serviceaccounts/{n}")[0] == 404: self.c.make(f"{CORE}/namespaces/{ns}/serviceaccounts", {"metadata": {"name": n}})
        spec = {}
        if pod: self.c.make(f"{CORE}/namespaces/{ns}/pods", {"metadata": {"name": pod}, "spec": {"serviceAccountName": n, "containers": [BOX("example.invalid/web:1")]}}); spec = {"boundObjectRef": {"kind": "Pod", "apiVersion": "v1", "name": pod, "uid": self.c.call("GET", f"{CORE}/namespaces/{ns}/pods/{pod}")[1]["metadata"]["uid"]}}
        self.tok[f"{who}/{pod}" if pod else who] = self.c.make(f"{CORE}/namespaces/{ns}/serviceaccounts/{n}/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": spec})["status"]["token"]

    def ask(self, what, who, verb, path, body=None, src=OFFICE, agent="kubectl/v1.38.0", kind="application/json", file="audit.jsonl", stage="ResponseComplete"):
        """One request, and the line that the API server writes about it."""
        before = len(open(self.audit).readlines()); x = ssl.create_default_context(); x.check_hostname = False; x.verify_mode = ssl.CERT_NONE
        h = http.client.HTTPSConnection("127.0.0.1", self.c.port, timeout=15, context=x, source_address=(src, 0)); head = {"User-Agent": agent, "Content-Type": kind}
        if who: head["Authorization"] = "Bearer " + self.tok[who]
        h.request(verb, path, json.dumps(body) if body is not None else None, head); r = h.getresponse(); r.read(); h.close(); hit = []
        for _ in range(50):
            hit = [e for e in map(json.loads, open(self.audit).readlines()[before:]) if e["stage"] in (stage, "ResponseStarted" if r.status == 401 else stage) and e.get("userAgent") == agent and e["requestURI"] == path]
            if hit: break
            time.sleep(0.1)
        if not hit: raise SystemExit(f"{what}: {len(hit)} lines")
        e = hit[-1]; e["sourceIPs"] = [WHERE[a] for a in e["sourceIPs"]]; self.trim(e); self.rows.setdefault(file, []).append((what, e)); return r.status

    def trim(self, e):
        """Notes about field managers are long, and no rule reads them."""
        for k in ("requestObject", "responseObject"):
            if isinstance(e.get(k), dict) and isinstance(e[k].get("metadata"), dict): e[k]["metadata"].pop("managedFields", None)

    def save(self, folder, letter):
        d = HERE / folder / "events"; d.mkdir(parents=True, exist_ok=True); n = 0
        for f, rows in self.rows.items():
            out = []
            for what, e in rows: n += 1; out.append(json.dumps({"id": f"{letter}{n}", "what": what, "event": e}, separators=(",", ":")) + "\n")
            (d / f).write_text("".join(out))
        for f, rows in self.rows.items():
            for what, e in rows: print("  ", folder[:3], f, what, "|", e["verb"], (e.get("objectRef") or {}).get("resource"), e["responseStatus"].get("code"), e["requestURI"][:70])
        self.rows = {}


def case_23(l):
    l.ns("shop", "bank", "ingress", "monitoring", "certs"); S = lambda ns: f"{CORE}/namespaces/{ns}/secrets"
    for ns, n in (("shop", "web-db"), ("bank", "payroll"), ("certs", "tls-1")): l.c.make(S(ns), {"metadata": {"name": n}, "stringData": {"password": "FAKE-7731"}})
    l.role("all-secrets", [RIGHTS(["get", "list", "watch"], ["secrets"])]); l.role("one-secret", [RIGHTS(["get"], ["secrets"])]); l.role("views", [RIGHTS(["get", "list"], ["pods"])])
    for a in ("shop:web", "ingress:ingress-controller", "monitoring:chart-agent", "certs:certs-controller"): l.account(a)
    l.bind("all-secrets", "ingress:ingress-controller", "monitoring:chart-agent"); l.bind("one-secret", "shop:web", ns="shop"); l.bind("all-secrets", "certs:certs-controller", ns="certs"); l.bind("views", "mona@example.com")
    A = CORE + "/secrets"
    l.ask("an app reads its own secret", "shop:web", "GET", S("shop") + "/web-db", src=WEB, agent="shop/1.0"); l.ask("a controller lists one namespace", "certs:certs-controller", "GET", S("certs"), src=TOOL, agent="certs-controller/1.0")
    l.ask("the ingress controller starts", "ingress:ingress-controller", "GET", A + "?limit=500", src=TOOL, agent="ingress-controller/1.0"); l.ask("the ingress controller keeps watching", "ingress:ingress-controller", "GET", A + "?watch=true&timeoutSeconds=1", src=TOOL, agent="ingress-controller/1.0")
    l.ask("the chart account listed every secret", "monitoring:chart-agent", "GET", A + "?limit=500", src=OTHER); l.ask("the chart account listed every secret", "monitoring:chart-agent", "GET", A, src=OTHER, agent="curl/8.0")
    l.ask("the chart account watched every secret", "monitoring:chart-agent", "GET", A + "?watch=true&timeoutSeconds=1", src=OTHER, agent="curl/8.0")
    for ns in ("shop", "bank", "certs"): l.ask("one namespace after the other", "monitoring:chart-agent", "GET", S(ns), src=OTHER, agent="curl/8.0")
    l.ask("refused: this person may not", "mona", "GET", A + "?limit=500"); l.save("023-every-secret", "s")


def case_24(l):
    l.ns("ci", "shop", "gitops"); l.account("ci:runner"); l.account("gitops:gitops"); l.role("binds", [RIGHTS(["create", "get", "patch"], ["clusterrolebindings", "rolebindings", "clusterroles"], ["rbac.authorization.k8s.io"])]); l.bind("binds", "mona@example.com"); l.bind("cluster-admin", "gitops:gitops")
    B = RBAC + "/clusterrolebindings"; sa = {"kind": "ServiceAccount", "name": "runner", "namespace": "ci"}; ref = lambda r: {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": r}; b = lambda n, r, s=sa: {"metadata": {"name": n}, "roleRef": ref(r), "subjects": [s]}
    l.ask("a new binding to cluster-admin", "sara", "POST", B, b("ci-runner", "cluster-admin")); l.ask("one more name in an old binding", "sara", "PATCH", B + "/cluster-admin", {"subjects": [{"kind": "Group", "name": "system:masters", "apiGroup": "rbac.authorization.k8s.io"}, sa]}, kind="application/merge-patch+json")
    l.ask("every right, in one namespace", "sara", "POST", f"{RBAC}/namespaces/shop/rolebindings", b("runner-in-shop", "cluster-admin")); l.ask("a new role with every right", "sara", "POST", RBAC + "/clusterroles", {"metadata": {"name": "log-reader"}, "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]})
    l.ask("a binding to the role with the harmless name", "sara", "POST", B, b("log-reader", "log-reader"))
    l.ask("a binding to a small role", "gitops:gitops", "POST", B, b("runner-views", "view"), src=TOOL, agent="gitops/1.0"); l.ask("a small new role", "gitops:gitops", "POST", RBAC + "/clusterroles", {"metadata": {"name": "reads-pods"}, "rules": [RIGHTS(["get", "list"], ["pods"])]}, src=TOOL, agent="gitops/1.0")
    l.ask("refused: she does not have these rights herself", "mona", "POST", B, b("mona-too", "cluster-admin", {"kind": "User", "name": "mona@example.com", "apiGroup": "rbac.authorization.k8s.io"})); l.save("024-new-cluster-admin", "b")


def case_25(l):
    l.ns("shop"); l.c.make(f"{CORE}/namespaces/shop/configmaps", {"metadata": {"name": "settings"}, "data": {"a": "b"}})
    for p in ("/livez", "/readyz", "/healthz", "/version"): l.ask("a health check", None, "GET", p, src=NODE, agent="kube-probe/1.38")
    if l.c.call("GET", CORE + "/namespaces/kube-public")[0] == 404: l.ns("kube-public")
    P = f"{CORE}/namespaces/kube-public/configmaps"; l.c.make(P, {"metadata": {"name": "cluster-info"}, "data": {}}); l.role("cluster-info", [{**RIGHTS(["get"], ["configmaps"]), "resourceNames": ["cluster-info"]}]); l.bind("cluster-info", "system:unauthenticated", ns="kube-public"); time.sleep(1)
    l.ask("a new node reads the public card of the cluster", None, "GET", P + "/cluster-info", src=NODE, agent="kubeadm/v1.38.0")
    for p in (CORE + "/pods", CORE + "/secrets", "/metrics"): l.ask("refused: a stranger looks around", None, "GET", p, src=SCAN, agent="scanner/1.0")
    l.role("looks", LOOKS); l.bind("looks", "system:unauthenticated"); l.role("metrics", [{"nonResourceURLs": ["/metrics"], "verbs": ["get"]}]); l.bind("metrics", "system:unauthenticated"); time.sleep(1)
    for p in (CORE + "/pods", CORE + "/configmaps", "/apis/apps/v1/deployments"): l.ask("a stranger reads the cluster", None, "GET", p, src=SCAN, agent="scanner/1.0")
    l.ask("a stranger reads the numbers of the server", None, "GET", "/metrics", src=SCAN, agent="scanner/1.0"); l.save("025-nobody", "n")


def case_25_closed(l):
    l.role("looks", LOOKS); l.bind("looks", "system:unauthenticated"); time.sleep(1); l.ask("a health check, with the closed list", None, "GET", "/livez", src=NODE, agent="kube-probe/1.38", file="closed-list.jsonl")
    l.ask("the same stranger, with the closed list", None, "GET", CORE + "/pods", src=SCAN, agent="scanner/1.0", file="closed-list.jsonl")
    d = HERE / "025-nobody/events"; old = (d / "audit.jsonl").read_text(); l.save("025-nobody", "c"); (d / "audit.jsonl").write_text(old)


def case_27(l):
    l.ns("shop", "gitops"); l.account("gitops:gitops"); l.bind("everything-in-batch", "gitops:gitops", "mona@example.com"); G = dict(src=TOOL, agent="gitops/1.0")
    if l.c.call("GET", CORE + "/namespaces/kube-system")[0] == 404: l.ns("kube-system")
    J = lambda ns: f"/apis/batch/v1/namespaces/{ns}/cronjobs"; tpl = lambda spec: {"jobTemplate": {"spec": {"template": {"spec": {"restartPolicy": "Never", **spec}}}}}; job = lambda n, image: {"metadata": {"name": n}, "spec": {"schedule": "0 3 * * *", **tpl({"containers": [BOX(image)]})}}
    dep = lambda n, image: {"metadata": {"name": n}, "spec": {"selector": {"matchLabels": {"a": n}}, "template": {"metadata": {"labels": {"a": n}}, "spec": {"containers": [BOX(image)]}}}}
    for ns, n, i in (("shop", "web", "registry.example.com/shop/web:41"), ("kube-system", "backup-agent", "registry.example.com/platform/backup:7")): l.ask("a normal release", "gitops:gitops", "POST", f"/apis/apps/v1/namespaces/{ns}/deployments", dep(n, i), **G)
    l.ask("the platform team plans its backup", "gitops:gitops", "POST", J("kube-system"), job("etcd-backup", "registry.example.com/platform/backup:7"), **G); l.ask("a new version of the backup", "gitops:gitops", "PATCH", J("kube-system") + "/etcd-backup", {"spec": tpl({"containers": [BOX("registry.example.com/platform/backup:8")]})}, kind="application/strategic-merge-patch+json", **G)
    l.ask("the shop plans a report", "mona", "POST", J("shop"), job("report", "registry.example.com/shop/report:1"))
    l.ask("a new job in the system namespace", "mona", "POST", J("kube-system"), job("node-metrics-sync", "docker.example.net/tools/sync:latest")); l.ask("an old job got another image", "mona", "PATCH", J("kube-system") + "/etcd-backup", {"spec": tpl({"containers": [BOX("docker.example.net/tools/helper:latest")]})}, kind="application/strategic-merge-patch+json")
    l.ask("an old job got a second container", "mona", "PATCH", J("kube-system") + "/etcd-backup", {"spec": tpl({"initContainers": [{"name": "i", "image": "mirror.example.net/base/prepare:2"}]})}, kind="application/strategic-merge-patch+json")
    l.ask("a changed image under a name that we know", "mona", "PATCH", J("kube-system") + "/node-metrics-sync", {"spec": tpl({"containers": [BOX("registry.example.com/platform/backup:9")]})}, kind="application/strategic-merge-patch+json"); l.save("027-cronjob-in-kube-system", "j")


def case_28(l):
    l.ns("shop", "ci", "monitoring"); l.role("reads-shop", [RIGHTS(["get", "list"], ["pods", "configmaps"])])
    for a, p in (("shop:web", "web-1"), ("shop:web", "web-2"), ("shop:web", "web-3"), ("monitoring:node-agent", "node-agent-1"), ("ci:deployer", None)): l.account(a, p)
    l.bind("reads-shop", "shop:web", "monitoring:node-agent", "ci:deployer"); P, M = f"{CORE}/namespaces/shop/pods", f"{CORE}/namespaces/shop/configmaps"
    for i in range(2): l.ask("the pod web-1 at work", "shop:web/web-1", "GET", M, src=WEB, agent="shop/1.0")
    l.ask("the pod web-2 at work", "shop:web/web-2", "GET", M, src=WEB2, agent="shop/1.0"); l.ask("an agent that uses the network of the node", "monitoring:node-agent/node-agent-1", "GET", P, src=NODE, agent="node-agent/2.1"); l.ask("the pipeline comes from outside, as always", "ci:deployer", "GET", P, src=CI, agent="deploy/3.0")
    l.ask("the token of web-1, from a home", "shop:web/web-1", "GET", P, src=HOME, agent="kubectl/v1.38.0"); l.ask("the token of web-3 is used only outside", "shop:web/web-3", "GET", P, src=HOME, agent="curl/8.0"); l.ask("the token of web-2, from another pod", "shop:web/web-2", "GET", P, src=OTHER, agent="curl/8.0")
    l.c.call("DELETE", f"{P}/web-3?gracePeriodSeconds=0"); time.sleep(12); l.ask("the pod is gone, and the token is dead", "shop:web/web-3", "GET", P, src=HOME, agent="curl/8.0"); l.save("028-token-outside", "t")


def case_29(l):
    l.ns("shop", "monitoring", "gitops"); [l.account(a) for a in ("shop:web", "monitoring:chart-agent", "monitoring:watcher", "gitops:gitops")]
    many = ["pods", "services", "configmaps", "secrets", "nodes", "namespaces", "serviceaccounts"]; l.role("reads-all", [RIGHTS(["get", "list", "watch"], many)]); l.bind("reads-all", "monitoring:chart-agent", "monitoring:watcher"); l.role("reads-pods", [RIGHTS(["get", "list"], ["pods"])]); l.bind("reads-pods", "mona@example.com"); A = "/apis/authorization.k8s.io/v1/"
    rules = lambda what, who, **k: l.ask(what + ": all my rights", who, "POST", A + "selfsubjectrulesreviews", {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectRulesReview", "spec": {"namespace": "shop"}}, **k); may = lambda what, who, verb, res, **k: l.ask(what + ": may I do this", who, "POST", A + "selfsubjectaccessreviews", {"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview", "spec": {"resourceAttributes": {"verb": verb, "resource": res}}}, **k)
    w = "a web pod asks, and most doors are closed"; rules(w, "shop:web", src=WEB, agent="curl/8.0"); [l.ask(w + ": a list", "shop:web", "GET", f"{CORE}/{r}", src=WEB, agent="curl/8.0") for r in many]
    w = "a strong account asks one question at a time"; [may(w, "monitoring:chart-agent", "list", r, src=OTHER, agent="curl/8.1") for r in ("secrets", "nodes")]; [l.ask(w + ": a list", "monitoring:chart-agent", "GET", f"{CORE}/{r}", src=OTHER, agent="curl/8.1") for r in many]
    w = "a person asks if she may deploy"; rules(w, "mona"); may(w, "mona", "create", "deployments"); l.ask(w + ": a list", "mona", "GET", CORE + "/pods")
    w = "a deploy tool asks before it works"; [may(w, "gitops:gitops", v, "deployments", src=TOOL, agent="gitops/1.0") for v in ("create", "patch", "delete", "get")]
    w = "a controller starts and lists everything"; [l.ask(w + ": a list", "monitoring:watcher", "GET", f"{CORE}/{r}", src=TOOL, agent="watcher/1.0") for r in many]; l.save("029-what-may-i-do", "q")


class Guard(http.server.BaseHTTPRequestHandler):
    """The webhook. It refuses each privileged pod."""
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["request"]; bad = any((c.get("securityContext") or {}).get("privileged") for c in q["object"]["spec"]["containers"])
        out = json.dumps({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": {"uid": q["uid"], "allowed": not bad, **({"status": {"message": "privileged pods are not allowed here"}} if bad else {})}}).encode(); self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def log_message(self, *a): pass


def case_30(l):
    import base64
    t = l.tmp; subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=guard", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", t + "/g.key", "-out", t + "/g.crt"], check=True, capture_output=True); ca = base64.b64encode(open(t + "/g.crt", "rb").read()).decode()
    port = lab.port()
    def up(): h = http.server.ThreadingHTTPServer(("127.0.0.1", port), Guard); c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(t + "/g.crt", t + "/g.key"); h.socket = c.wrap_socket(h.socket, server_side=True); threading.Thread(target=h.serve_forever, daemon=True).start(); return h
    V, P, n = HOOK + "/validatingwebhookconfigurations", f"{CORE}/namespaces/shop/pods", iter(range(99)); l.ns("shop", "certs"); l.account("certs:ca-injector"); l.role("hooks", [RIGHTS(["get", "patch"], ["validatingwebhookconfigurations"], ["admissionregistration.k8s.io"])]); l.bind("hooks", "certs:ca-injector")
    cfg = {"metadata": {"name": "pod-guard"}, "webhooks": [{"name": "pod-guard.example.com", "admissionReviewVersions": ["v1"], "sideEffects": "None", "timeoutSeconds": 2, "failurePolicy": "Fail", "rules": [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}], "clientConfig": {"url": f"https://127.0.0.1:{port}/", "caBundle": ca}}]}
    pod = lambda priv: {"metadata": {"name": f"debug-{next(n)}"}, "spec": {"containers": [BOX("example.invalid/tool:1", **({"securityContext": {"privileged": True}} if priv else {}))]}}; J = dict(kind="application/json-patch+json"); h = up(); l.c.make(V, cfg); time.sleep(2)
    l.ask("the guard refuses a privileged pod", "sara", "POST", P, pod(True)); l.ask("an ordinary pod", "sara", "POST", P, pod(False)); l.ask("the certificate of the guard is renewed", "certs:ca-injector", "PATCH", V + "/pod-guard", [{"op": "replace", "path": "/webhooks/0/clientConfig/caBundle", "value": ca}], src=TOOL, agent="ca-injector/1.0", **J)
    l.ask("the guard was removed", "sara", "DELETE", V + "/pod-guard"); time.sleep(2); l.ask("a privileged pod, and nobody asks", "sara", "POST", P, pod(True)); l.c.make(V, cfg); time.sleep(2)
    l.ask("the guard skips one namespace", "sara", "PATCH", V + "/pod-guard", [{"op": "add", "path": "/webhooks/0/namespaceSelector", "value": {"matchExpressions": [{"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": ["shop"]}]}}], **J); time.sleep(2); l.ask("a privileged pod, and nobody asks", "sara", "POST", P, pod(True))
    l.ask("an error of the guard is ignored from now on", "sara", "PATCH", V + "/pod-guard", [{"op": "replace", "path": "/webhooks/0/namespaceSelector", "value": {}}, {"op": "replace", "path": "/webhooks/0/failurePolicy", "value": "Ignore"}], **J); time.sleep(2); h.shutdown(); h.server_close(); l.ask("the guard does not answer, and the pod comes in", "sara", "POST", P, pod(True)); l.save("030-webhook-missing", "w")


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a.add_argument("cases", nargs="*", type=int); a = a.parse_args()
    for no, f in ((23, case_23), (24, case_24), (25, case_25), (25, case_25_closed), (27, case_27), (28, case_28), (29, case_29), (30, case_30)):
        if a.cases and no not in a.cases: continue
        l = Lab(a.bin, {"apiVersion": "apiserver.config.k8s.io/v1", "kind": "AuthenticationConfiguration", "anonymous": {"enabled": True, "conditions": [{"path": p} for p in ("/livez", "/readyz", "/healthz")]}} if f is case_25_closed else None)
        try: f(l)
        finally: l.c.stop()
    print("Kubernetes API server", l.version)
