#!/usr/bin/env python3
"""Which accounts of programs hold rights over the whole cluster, and did they ever use them? It reads files and changes nothing.

  kubectl get clusterroles,clusterrolebindings -o json > roles.json
  operator_rights.py roles.json                   every service account with a dangerous right in all namespaces
  operator_rights.py roles.json --log audit.log   also: in which namespaces it was really seen
  operator_rights.py roles.json --gate            exit 1 if there is one

It reads bindings for the whole cluster only. A right that an account gets through a group is not followed."""
import argparse, collections, json, sys

DANGER = [("reads every secret", "secrets", {"get", "list", "watch"}), ("runs commands in every pod", "pods/exec", {"create", "get"}), ("starts programs everywhere", "pods", {"create"}), ("starts programs everywhere", "deployments", {"create", "patch", "update"}),
          ("starts programs everywhere", "daemonsets", {"create", "patch", "update"}), ("hands out rights", "clusterrolebindings", {"create", "patch", "update"}), ("hands out rights", "clusterroles", {"bind", "escalate"})]


def rights(rules):
    out = []
    for r in rules or []:
        if r.get("resourceNames"): continue  # a right for one named object is not a right over the cluster
        res, verbs = set(r.get("resources", [])), set(r.get("verbs", []))
        for say, what, need in DANGER:
            if (res & {what, "*"}) and (verbs & need or "*" in verbs) and say not in out: out.append(say)
    return out


def scan(objects, log=()):
    items = objects.get("items", objects) if isinstance(objects, dict) else objects
    roles = {o["metadata"]["name"]: o.get("rules") for o in items if o["kind"] == "ClusterRole"}; seen = collections.defaultdict(set); out = []
    for e in log:
        u = e.get("user", {}).get("username", ""); ns = e.get("objectRef", {}).get("namespace")
        if u.startswith("system:serviceaccount:") and ns: seen[u.split(":", 2)[2].replace(":", "/")].add(ns)
    for b in items:
        if b["kind"] != "ClusterRoleBinding": continue
        for s in b.get("subjects") or []:
            if s.get("kind") != "ServiceAccount": continue
            who, can = f"{s['namespace']}/{s['name']}", rights(roles.get(b["roleRef"]["name"]))
            if can: out.append({"who": who, "role": b["roleRef"]["name"], "can": can, "used_in": sorted(seen[who]) if log else None})
    return sorted(out, key=lambda x: (-len(x["can"]), x["who"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--log"); a.add_argument("--gate", action="store_true"); a = a.parse_args()
    log = [json.loads(l) for l in open(a.log, encoding="utf-8") if l.strip()] if a.log else ()
    found = scan(json.load(open(a.file, encoding="utf-8")), log)
    for f in found: print(f"!! {f['who']} (role {f['role']}): {', '.join(f['can'])}" + (f"\n     seen in: {', '.join(f['used_in']) or 'no namespace in this log'}" if a.log else ""))
    if not found: print("   no service account holds a dangerous right over the whole cluster")
    return 1 if a.gate and found else 0


if __name__ == "__main__": sys.exit(main())
