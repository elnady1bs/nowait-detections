#!/usr/bin/env python3
"""Is device code sign-in open in our tenant? After the Storm-2372 device code
phishing campaign (Microsoft, Feb 2025), the single best control is a Conditional
Access policy that blocks the device code authentication flow for all but a small
named exception group. This reads a description of each tenant's setting and flags
an open flow or an oversized exception group. It reads JSON and changes nothing.

  device_code_policy.py tenants.json
  device_code_policy.py tenants.json --gate   exit 1 if the flow is not blocked

Input: {"tenants": [{"name", "device_code_blocked": bool,
                     "exception_count": int, "max_exception": int}]}
"""
import argparse, json, sys

def grade(t):
    flags = []
    blocked = bool(t.get("device_code_blocked", False))
    count = int(t.get("exception_count", 0))
    cap = int(t.get("max_exception", 10))
    if not blocked:
        flags.append("device code flow is NOT blocked (open to all users)")
    if blocked and count > cap:
        flags.append(f"exception group has grown to {count} (cap {cap})")
    return {"name": t.get("name", "?"), "flags": flags, "dangerous": not blocked}

def scan(tenants):
    return [grade(t) for t in tenants]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    tenants = data.get("tenants", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(tenants):
        if r["flags"]:
            print(("!! " if r["dangerous"] else "!  ") + f"{r['name']}: " + "; ".join(r["flags"]))
            if r["dangerous"]:
                bad += 1
        else:
            print(f"   {r['name']}: device code flow blocked, exception group within cap")
    if a.gate and bad:
        print(f"\n{bad} tenant(s) leave device code flow open.")
        sys.exit(1)

if __name__ == "__main__":
    main()
