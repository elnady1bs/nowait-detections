#!/usr/bin/env python3
"""Harmless lab: four kinds of Kubernetes tokens, five receivers. Who lets which token in, and what ends each token?

  python3 lab/token-without-address/run.py --bin FOLDER       the folder with kube-apiserver and etcd, see lab/pod-to-cloud/cluster.py. Needs openssl, and pip install pyyaml.

The API server is real, and it makes and checks the tokens. There are no machines and no running programs. The four other receivers are small functions in this file: they do what programs do, a good and a careless one of each kind.
The old token without an end is normally written by a controller that we do not run. So we sign it ourselves with the key of the cluster, in the same form, and the real API server accepts it.
"""
import argparse, base64, importlib.util, json, pathlib, subprocess, tempfile, time

HERE = pathlib.Path(__file__).resolve(); s = importlib.util.spec_from_file_location("cluster", HERE.parents[1] / "pod-to-cloud/cluster.py"); lab = importlib.util.module_from_spec(s); s.loader.exec_module(lab)
b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode(); un = lambda t: base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
claims = lambda t: json.loads(un(t.split(".")[1]))
SA = "/api/v1/namespaces/shop/serviceaccounts/web"


def life(t):
    c = claims(t); return None if "exp" not in c else c["exp"] - c["iat"]


def ask(c, account, **spec):
    return c.make(f"/api/v1/namespaces/shop/serviceaccounts/{account}/token", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": spec})["status"]["token"]


def eternal(c):
    """An old token: a secret with a signed text, no end and no receiver."""
    body = {"iss": "kubernetes/serviceaccount", "sub": "system:serviceaccount:shop:web", "kubernetes.io/serviceaccount/namespace": "shop", "kubernetes.io/serviceaccount/secret.name": "web-old", "kubernetes.io/serviceaccount/service-account.name": "web", "kubernetes.io/serviceaccount/service-account.uid": c.call("GET", SA)[1]["metadata"]["uid"]}
    h = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps(body).encode())
    t = h + "." + b64(subprocess.run(["openssl", "dgst", "-sha256", "-sign", c.d + "/sa.key"], input=h.encode(), capture_output=True, check=True).stdout)
    c.make("/api/v1/namespaces/shop/secrets", {"metadata": {"name": "web-old", "annotations": {"kubernetes.io/service-account.name": "web"}}, "type": "kubernetes.io/service-account-token", "data": {"token": base64.b64encode(t.encode()).decode()}}); return t


def review(c, t, *to):
    """The question to the cluster: is this token good? With or without the name of the receiver."""
    r = c.make("/apis/authentication.k8s.io/v1/tokenreviews", {"apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview", "spec": {"token": t, **({"audiences": list(to)} if to else {})}})["status"]; return bool(r.get("authenticated"))


def alone(c, t, to=None):
    """A program that never asks the cluster. It checks the signature with the public key, and the time."""
    h, p, g = t.split(".")
    with tempfile.NamedTemporaryFile() as f:
        f.write(un(g)); f.flush(); ok = subprocess.run(["openssl", "dgst", "-sha256", "-verify", c.d + "/sa.pub", "-signature", f.name], input=f"{h}.{p}".encode(), capture_output=True).returncode == 0
    x = claims(t); return ok and x.get("exp", 1e12) > time.time() and (to is None or to in x.get("aud", []))


RECEIVERS = [("The cluster itself", lambda c, t: c.call("GET", "/api/v1/namespaces/shop/configmaps", token=t)[0] == 200), ("Vault, asks the cluster, forgets its name", lambda c, t: review(c, t)), ("Vault, asks and says its name", lambda c, t: review(c, t, "vault")),
             ("Vault, checks alone, forgets its name", lambda c, t: alone(c, t)), ("Vault, checks alone and looks for its name", lambda c, t: alone(c, t, "vault"))]


def trial(c):
    """The two files from policy/: does the cluster take them, and do they do what they say? A person and a helper program with small rights both try."""
    import yaml
    N = "/api/v1/namespaces/shop"; load = lambda f: list(yaml.safe_load_all((HERE.parents[2] / "policy" / f).read_text()))
    c.make(N + "/serviceaccounts", {"metadata": {"name": "helper"}}); c.make(f"{lab.RBAC}/namespaces/shop/roles", {"metadata": {"name": "helper"}, "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["create"]}]}); c.make(f"{lab.RBAC}/namespaces/shop/rolebindings", {"metadata": {"name": "helper"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "helper"}, "subjects": [{"kind": "ServiceAccount", "name": "helper", "namespace": "shop"}]})
    h = ask(c, "helper"); eternal_ = lambda n: {"metadata": {"name": n, "annotations": {"kubernetes.io/service-account.name": "web"}}, "type": "kubernetes.io/service-account-token"}; make = lambda b, t=None: c.call("POST", N + "/secrets", b, t)[0] == 201
    out = [("Without the policy, a helper that may create secrets orders a token without an end", make(eternal_("a"), h))]
    for d in load("no_eternal_tokens.vap.yaml"): c.make("/apis/admissionregistration.k8s.io/v1/" + ("validatingadmissionpolicybindings" if "Binding" in d["kind"] else "validatingadmissionpolicies"), d)
    for i in range(60):  # a new policy needs some seconds
        if not make(eternal_(f"wait-{i}")): break
        time.sleep(0.5)
    out += [("With the policy, the helper orders one", make(eternal_("b"), h)), ("With the policy, the administrator orders one", make(eternal_("c"))), ("With the policy, a normal secret", make({"metadata": {"name": "d"}, "stringData": {"password": "FAKE"}}, h))]
    p = c.make(N + "/pods", load("token_with_an_address.pod.yaml")[0]); src = [x["serviceAccountToken"] for v in p["spec"]["volumes"] for x in (v.get("projected") or {}).get("sources", []) if "serviceAccountToken" in x]
    return out + [("The pod from policy/ still gets a token for the cluster", any("audience" not in x for x in src))]


def run(folder, audit=None):
    out = {}
    for strict in (False, True):
        c = lab.Cluster(folder, None if strict else audit, more=["--service-account-extend-token-expiration=false"] if strict else [])
        try:
            subprocess.run(["openssl", "rsa", "-in", c.d + "/sa.key", "-pubout", "-out", c.d + "/sa.pub"], check=True, capture_output=True)
            c.make("/api/v1/namespaces", {"metadata": {"name": "shop"}}); c.make("/api/v1/namespaces/shop/serviceaccounts", {"metadata": {"name": "web"}})
            c.make(f"{lab.RBAC}/namespaces/shop/roles", {"metadata": {"name": "web"}, "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]}); c.make(f"{lab.RBAC}/namespaces/shop/rolebindings", {"metadata": {"name": "web"}, "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "web"}, "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "shop"}]})
            p = c.make("/api/v1/namespaces/shop/pods", lab.pod("web-1", "web")); sec = next(x["serviceAccountToken"]["expirationSeconds"] for v in p["spec"]["volumes"] for x in (v.get("projected") or {}).get("sources", []) if "serviceAccountToken" in x)
            pod = {"kind": "Pod", "apiVersion": "v1", "name": "web-1", "uid": p["metadata"]["uid"]}
            # The machine asks for exactly what the cluster wrote into the pod.
            default = ask(c, "web", boundObjectRef=pod, expirationSeconds=sec)
            if strict: out["strict"] = life(default); continue
            T = [("In each pod by default", default), ("For Vault only, tied to the pod, 10 minutes", ask(c, "web", boundObjectRef=pod, expirationSeconds=600, audiences=["vault"])), ("Made by hand for the cluster, tied to nothing, 24 hours", ask(c, "web", expirationSeconds=86400)), ("Old token in a secret", eternal(c))]
            out["version"] = c.call("GET", "/version")[1]["gitVersion"]; out["asked"] = sec
            out["rows"] = [(n, life(t), [f(c, t) for _, f in RECEIVERS]) for n, t in T]
            c.call("DELETE", "/api/v1/namespaces/shop/pods/web-1?gracePeriodSeconds=0"); t0 = time.time()
            while RECEIVERS[0][1](c, default) and time.time() - t0 < 90: time.sleep(0.5)
            time.sleep(11); out["after"] = [(n, [f(c, t) for _, f in RECEIVERS]) for n, t in T]  # the answers of the cluster are remembered for some seconds, so we wait
            again = lambda: (time.sleep(12), [(n, [f(c, t) for _, f in RECEIVERS]) for n, t in T])[1]
            out["label"] = []
            for on in (True, False):  # the soft way: a label stops the old token, and takes nothing away
                o = c.call("GET", "/api/v1/namespaces/shop/secrets/web-old")[1]; o["metadata"]["labels"] = {**(o["metadata"].get("labels") or {}), "kubernetes.io/legacy-token-invalid-since": "2026-12-28"} if on else {}
                c.call("PUT", "/api/v1/namespaces/shop/secrets/web-old", o); time.sleep(12); out["label"].append(RECEIVERS[0][1](c, T[3][1]))
            c.call("DELETE", "/api/v1/namespaces/shop/secrets/web-old"); out["secret"] = again()
            c.call("DELETE", SA); c.make("/api/v1/namespaces/shop/serviceaccounts", {"metadata": {"name": "web"}}); out["account"] = again()  # deleted, and made again with the same name
            out["policy"] = trial(c)
        finally: c.stop()
    return out


if __name__ == "__main__":
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("--bin", required=True); a.add_argument("--keep-audit"); a = a.parse_args(); r = run(a.bin, a.keep_audit); yes = lambda x: "IN" if x else "no"
    print(f"Kubernetes API server {r['version']}\n"); W = 60; show = lambda h: "never ends" if h is None else f"{h / 86400:.0f} days" if h > 172800 else f"{h / 60:.0f} minutes" if h < 7200 else f"{h / 3600:.0f} hours"
    for i, (n, _) in enumerate(RECEIVERS, 1): print(f"[{i}] {n}")
    def table(title, rows):
        print(f"\n{title:<{W}}" + "".join(f"[{i}]  " for i in range(1, 6)).rstrip())
        for n, x in rows: print(f"{'  ' + n:<{W}}" + "".join(f"{yes(v):<5}" for v in x).rstrip())
    print("\nHow long it lives"); [print(f"{'  ' + n:<{W}}{show(h)}") for n, h, _ in r["rows"]]
    table("1. All is normal", [(n, x) for n, _, x in r["rows"]]); table("2. The pod is deleted", r["after"]); table("3. The secret is deleted too", r["secret"]); table("4. The account too, and it is made again with the same name", r["account"])
    print("\nThe soft way for the old token, before its secret was deleted"); [print(f"  {n:<84}{'YES' if v else 'no'}") for n, v in zip(("With the label kubernetes.io/legacy-token-invalid-since, it opens the cluster", "The label is taken away, it opens the cluster"), r["label"])]
    print("\nThe two files in policy/")
    for n, v in r["policy"]: print(f"  {n:<84}{'YES' if v else 'no'}")
    print(f"\nThe pod asks for {r['asked']} seconds, about an hour. By default the cluster gives {show(r['rows'][0][1])}. With --service-account-extend-token-expiration=false it gives {show(r['strict'])}.")
