#!/usr/bin/env python3
"""What does each Conditional Access policy quietly let through? A policy that
covers everyone, or every app, but carries an exclusion, has a hole in it on
purpose. This reads your exported Conditional Access policies and lists every
exclusion, and flags the dangerous shape: an all-users or all-apps policy with a
non-empty exclusion, especially an app exclusion, which weakens the policy for
everyone. It reads JSON and changes nothing.

  ca_exclusions.py policies.json
  ca_exclusions.py policies.json --gate     exit 1 on an all-apps policy with an app exclusion

Each policy:
  {"name":"...","state":"enabled","includeUsers":["All"],"includeApps":["All"],
   "excludeUsers":[...],"excludeGroups":[...],"excludeApps":[...]}

Exclusions exist for real reasons (break-glass, service accounts). The point is
that each one is named, small, and reviewed, not forgotten.
"""
import argparse, json, sys

ALL = {"all", "all_users", "allusers", "all_cloud_apps"}

def _is_all(v):
    return any(str(x).lower() in ALL for x in (v or []))

def grade(pol):
    out = {"name": pol.get("name", "?"), "state": pol.get("state", "?"),
           "excl_users": len(pol.get("excludeUsers") or []),
           "excl_groups": len(pol.get("excludeGroups") or []),
           "excl_apps": len(pol.get("excludeApps") or []),
           "flags": []}
    all_users = _is_all(pol.get("includeUsers"))
    all_apps = _is_all(pol.get("includeApps"))
    if all_apps and out["excl_apps"]:
        out["flags"].append("all-apps policy with an app exclusion: weakens it for everyone")
    if all_users and (out["excl_users"] or out["excl_groups"]):
        out["flags"].append("all-users policy with a user or group exclusion")
    return out

def scan(policies):
    return [grade(p) for p in policies if str(p.get("state", "enabled")).lower() != "disabled"]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    policies = data.get("policies", data) if isinstance(data, dict) else data
    rows = scan(policies)
    gate_hits = 0
    for r in rows:
        if r["flags"]:
            for f in r["flags"]:
                print(f"! {r['name']}: {f}")
                if "all-apps policy with an app exclusion" in f:
                    gate_hits += 1
        else:
            tot = r["excl_users"] + r["excl_groups"] + r["excl_apps"]
            print(f"  {r['name']}: {tot} exclusion(s)")
    if a.gate and gate_hits:
        print(f"\n{gate_hits} all-apps policy(ies) carry an app exclusion.")
        sys.exit(1)

if __name__ == "__main__":
    main()
