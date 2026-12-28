#!/usr/bin/env python3
"""Who in the cluster can create a pod, and so can own a node? If a subject can
create pods, or exec into them, and nothing stops the pod spec from asking for the
host, that subject can run a shell on the node. This reads your RBAC, roles and
bindings as JSON, and lists every subject that holds a pod-creating verb. It reads
data and changes nothing.

  who_can_make_pods.py rbac.json

Input is a list of roles and bindings exported from the cluster:
  {"roles":[{"name":"dev","rules":[{"resources":["pods"],"verbs":["create"]}]}],
   "bindings":[{"role":"dev","subjects":["alice","ci-bot"]}]}

Creating a pod is the dangerous verb; exec and attach reach a running one. The
list is who to scope down, and who to pair with an admission policy.
"""
import argparse, json, sys

POD_MAKERS = {"create", "*"}
POD_REACHERS = {"create", "exec", "attach", "*"}
POD_RES = {"pods", "pods/exec", "pods/attach", "deployments", "daemonsets",
           "replicasets", "statefulsets", "jobs", "cronjobs", "*"}

def _role_grants(rules):
    reach = set()
    for r in rules or []:
        res = {str(x).lower() for x in (r.get("resources") or [])}
        verbs = {str(v).lower() for v in (r.get("verbs") or [])}
        if res & POD_RES and verbs & POD_REACHERS:
            reach |= (verbs & POD_REACHERS)
    return reach

def analyze(data):
    roles = {r["name"]: _role_grants(r.get("rules")) for r in data.get("roles", [])}
    out = {}
    for b in data.get("bindings", []):
        reach = roles.get(b.get("role"), set())
        if not reach:
            continue
        for s in b.get("subjects", []):
            out.setdefault(s, set())
            out[s] |= reach
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    who = analyze(data)
    for s in sorted(who):
        verbs = sorted(who[s])
        makes = POD_MAKERS & who[s]
        mark = "!" if makes else "~"
        print(f"{mark} {s}: can {', '.join(verbs)} pods"
              + ("  (can create: can own a node)" if makes else "  (can reach a running pod)"))
    if not who:
        print("No subject can create or reach pods in this RBAC.")

if __name__ == "__main__":
    main()
