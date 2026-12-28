#!/usr/bin/env python3
"""The entry point that ran the config, offline. An ingress controller builds an
nginx config from an Ingress annotation and validates it by running it, so a
crafted annotation can execute. We model four setups and see how far the injection
gets. No real Kubernetes: a 'secret scope' is a set of namespaces, and 'running
the config' is a flag.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

ALL_NAMESPACES = {"default", "payments", "identity", "data"}

def attempt(patched, admission_reach, secret_scope):
    """Returns what the injection achieved. secret_scope: 'cluster' or 'scoped'."""
    # 1. can the attacker even reach the admission controller?
    if admission_reach == "api-server":
        return {"reached": False, "ran": False, "secrets_read": 0, "note": "submission never reached the controller"}
    # 2. patched controller rejects the injecting annotation
    if patched:
        return {"reached": True, "ran": False, "secrets_read": 0, "note": "annotation rejected before config was built"}
    # 3. unpatched: the config is validated by running it, so the injection executes
    readable = ALL_NAMESPACES if secret_scope == "cluster" else {"ingress-nginx"}
    return {"reached": True, "ran": True, "secrets_read": len(readable),
            "note": "code ran in the pod; token read " + ("every namespace" if secret_scope == "cluster" else "only its own")}

def main():
    out = ["The entry point that ran the config", "=" * 40, "",
           "A crafted Ingress annotation; the controller validates config by running it.", ""]
    setups = [
        ("Unpatched, admission reachable, cluster-wide secret scope", dict(patched=False, admission_reach="pod-network", secret_scope="cluster")),
        ("Unpatched, admission reachable, RBAC scoped to its own secrets", dict(patched=False, admission_reach="pod-network", secret_scope="scoped")),
        ("Unpatched, admission reachable only by the API server", dict(patched=False, admission_reach="api-server", secret_scope="cluster")),
        ("Patched, snippet annotations disabled", dict(patched=True, admission_reach="pod-network", secret_scope="cluster")),
    ]
    for label, kw in setups:
        r = attempt(**kw)
        out.append(label + ":")
        out.append(f"    ran in pod: {'yes' if r['ran'] else 'no'}, secrets read: {r['secrets_read']}  <-- {r['note']}")
        verdict = ("FULL TAKEOVER" if r["secrets_read"] >= len(ALL_NAMESPACES)
                   else "contained" if r["ran"] else "blocked")
        out.append(f"    -> {verdict}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "The injection ran whenever the controller was unpatched and reachable.",
            "What changed the blast was the secret scope: cluster-wide meant the",
            "whole cluster; scoped meant a contained pod. Restricting admission",
            "or patching stopped it earlier. Cut the secret access first: it",
            "contains even the unpatched case, which the next CVE will reopen."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
