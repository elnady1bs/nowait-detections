#!/usr/bin/env python3
"""Which internal services run a privileged function on a direct call? This is
OWASP API5:2023 seen from inside the mesh: all authorization lives at the gateway,
and a service trusts any request that reaches it. This reads a description of each
service and flags the ones that expose a privileged function without checking the
caller or requiring the gateway. It reads JSON and changes nothing.

  service_authz_audit.py services.json
  service_authz_audit.py services.json --gate   exit 1 on a trusting service

Input: {"services": [{"name", "has_privileged": bool, "checks_caller": bool,
                     "requires_gateway_stamp": bool}]}
A service is safe if it checks the caller itself OR requires the gateway stamp
(ideally both); a privileged service that does neither is the finding.
"""
import argparse, json, sys

def grade(s):
    has_priv = bool(s.get("has_privileged", False))
    checks = bool(s.get("checks_caller", False))
    stamp = bool(s.get("requires_gateway_stamp", False))
    flags = []
    if has_priv and not checks and not stamp:
        flags.append("runs a privileged function with no caller check and no gateway stamp")
    elif has_priv and not checks:
        flags.append("relies only on the gateway stamp; a skipped call is unchecked")
    return {"name": s.get("name", "?"), "flags": flags,
            "dangerous": has_priv and not checks and not stamp}

def scan(services):
    return [grade(s) for s in services]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file"); ap.add_argument("--gate", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    svcs = data.get("services", data) if isinstance(data, dict) else data
    bad = 0
    for r in scan(svcs):
        if r["flags"]:
            print(("!! " if r["dangerous"] else "!  ") + f"{r['name']}: " + "; ".join(r["flags"]))
            if r["dangerous"]:
                bad += 1
        else:
            print(f"   {r['name']}: checks the caller on every request")
    if a.gate and bad:
        print(f"\n{bad} service(s) run a privileged function on an unchecked direct call.")
        sys.exit(1)

if __name__ == "__main__":
    main()
