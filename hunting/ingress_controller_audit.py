#!/usr/bin/env python3
"""Could our ingress controller turn one crafted Ingress into a cluster takeover?
After IngressNightmare (CVE-2025-1974, March 2025), the three things that decide
that are: is the controller patched, can anything but the API server reach its
admission endpoint, and can its service account read Secrets cluster-wide. This
reads a description of each controller and flags those. It reads JSON and changes
nothing.

  ingress_controller_audit.py controllers.json
  ingress_controller_audit.py controllers.json --gate   exit 1 on the dangerous shape

Input: {"controllers": [{"name", "version", "min_patched",
                         "admission_reach": "api-server"|"pod-network"|"internet",
                         "secret_scope": "cluster"|"scoped"}]}
"""
import argparse, json, sys

def _ver(v):
    parts = []
    for p in str(v).lstrip("vV").split("."):
        num = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)

def grade(c):
    flags = []
    unpatched = _ver(c.get("version", "0")) < _ver(c.get("min_patched", "0"))
    reach = str(c.get("admission_reach", "api-server")).lower()
    reachable = reach not in ("api-server", "apiserver")
    cluster_secrets = str(c.get("secret_scope", "scoped")).lower() == "cluster"
    if unpatched:
        flags.append(f"unpatched ({c.get('version')} < {c.get('min_patched')})")
    if reachable:
        flags.append(f"admission endpoint reachable from {reach}")
    if cluster_secrets:
        flags.append("service account can read Secrets cluster-wide")
    # dangerous: the prize is there (cluster secrets), or a reachable unpatched RCE
    dangerous = cluster_secrets or (unpatched and reachable)
    return {"name": c.get("name", "?"), "flags": flags, "dangerous": dangerous}

def scan(controllers):
    return [grade(c) for c in controllers]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    cs = data.get("controllers", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(cs):
        if r["flags"]:
            print(("!! " if r["dangerous"] else "!  ") + f"{r['name']}: " + "; ".join(r["flags"]))
            if r["dangerous"]:
                bad += 1
        else:
            print(f"   {r['name']}: patched, admission API-server-only, scoped secrets")
    if a.gate and bad:
        print(f"\n{bad} controller(s) in the dangerous shape (cluster secrets, or unpatched and reachable).")
        sys.exit(1)

if __name__ == "__main__":
    main()
