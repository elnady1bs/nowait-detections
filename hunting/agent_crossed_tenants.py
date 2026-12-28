#!/usr/bin/env python3
"""Did the agent act for one tenant on another tenant's data? This is the
confused-deputy signature in the log: a request opened by a user of tenant A
caused the agent to read or change a resource owned by tenant B. It reads the
agent's access log and flags every line where the resource's tenant is not the
requester's. It reads text and changes nothing.

  agent_crossed_tenants.py agent.log

Each log line is JSON:
  {"ts":"...","requester_tenant":"acme","resource_tenant":"globex",
   "action":"read","resource":"invoices/88"}

A match is not always an attack: a support engineer may be allowed across tenants.
So the hunt flags the crossing and leaves the allow-list to you.
"""
import argparse, json, sys

def look(lines, allow=()):
    hits = []
    for n, raw in enumerate(lines, 1):
        raw = raw.strip()
        if not raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        rq, rs = e.get("requester_tenant"), e.get("resource_tenant")
        if rq and rs and rq != rs and e.get("requester") not in allow and rq not in allow:
            hits.append({"line": n, "requester_tenant": rq, "resource_tenant": rs,
                         "action": e.get("action", "?"), "resource": e.get("resource", "?")})
    return hits

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--allow", nargs="*", default=[], help="requesters or tenants allowed across tenants")
    a = ap.parse_args()
    hits = look(open(a.log, encoding="utf-8", errors="replace"), set(a.allow))
    for h in hits:
        print(f"! line {h['line']}: {h['requester_tenant']} asked, agent {h['action']} "
              f"{h['resource']} owned by {h['resource_tenant']}")
    if not hits:
        print("No cross-tenant action in the log.")
    sys.exit(2 if hits else 0)

if __name__ == "__main__":
    main()
