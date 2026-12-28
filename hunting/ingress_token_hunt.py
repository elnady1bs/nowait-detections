#!/usr/bin/env python3
"""Did the ingress controller's token harvest the cluster? The controller reads a
few specific secrets in normal life, so the tell is its service account suddenly
reading secrets across many namespaces or creating workloads. This reads the
Kubernetes API audit log and flags that. It reads JSON and changes nothing.

  ingress_token_hunt.py audit.json --sa system:serviceaccount:ingress-nginx:ingress-nginx
  ingress_token_hunt.py audit.json                 (any SA matching 'ingress')

Input: a list of audit events, each {"user","verb","resource","namespace"}.
"""
import argparse, json, sys

SECRET_SPREAD = 3     # secret reads across this many namespaces = a harvest
WORKLOAD = {"pods", "deployments", "daemonsets", "jobs"}

def look(events, sa=None):
    ns_with_secret = set()
    workloads = []
    for e in events:
        user = str(e.get("user") or e.get("username") or "")
        if sa and user != sa:
            continue
        if sa is None and "ingress" not in user.lower():
            continue
        verb = str(e.get("verb", "")).lower()
        res = str(e.get("resource", "")).lower()
        ns = str(e.get("namespace", ""))
        if res == "secrets" and verb in ("get", "list", "watch"):
            ns_with_secret.add(ns)
        if res in WORKLOAD and verb in ("create", "update", "patch"):
            workloads.append((ns, res))
    reasons = []
    if len(ns_with_secret) >= SECRET_SPREAD:
        reasons.append(f"read Secrets across {len(ns_with_secret)} namespaces")
    if workloads:
        reasons.append(f"created/changed {len(workloads)} workload(s)")
    return {"reasons": reasons, "namespaces": len(ns_with_secret), "workloads": len(workloads)}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--sa", default=None)
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    events = data.get("events", data) if isinstance(data, dict) else data
    r = look(events, a.sa)
    if r["reasons"]:
        print("! ingress controller token: " + "; ".join(r["reasons"]))
        sys.exit(1)
    print("  the controller's token stayed within its normal secret reads")

if __name__ == "__main__":
    main()
