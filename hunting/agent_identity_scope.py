#!/usr/bin/env python3
"""Does one agent identity reach more than one tenant? A shared AI agent that
authenticates with a single broad credential can read and act for every tenant it
serves, so one user's request, or one planted instruction, can make it touch
another tenant's data. This reads a description of your agents and flags any whose
one identity spans tenants without being scoped to the requester. It reads JSON and
calls nothing.

  agent_identity_scope.py agents.json
  agent_identity_scope.py agents.json --gate      exit 1 if any agent identity spans tenants

Each agent entry:
  {"name": "...", "identity": "pooled|per_request|per_tenant",
   "tenants": ["t1","t2"], "on_behalf_of": true|false}

The safe shape is an agent that acts on behalf of the requester, with that user's
own permissions re-checked at each step, not a pooled identity that already holds
everyone's access.
"""
import argparse, json, sys

def grade(a):
    """Return (bad, why). bad=True means this agent is an open cross-tenant deputy."""
    ident = a.get("identity", "pooled")
    tenants = a.get("tenants") or []
    obo = bool(a.get("on_behalf_of"))
    if ident == "per_request" or obo:
        return False, "acts on behalf of the requester"
    if ident == "per_tenant" and len(tenants) <= 1:
        return False, "one identity, one tenant"
    if len(tenants) > 1:
        return True, f"one {ident} identity reaches {len(tenants)} tenants, not scoped to the requester"
    return False, "single tenant"

def scan(agents):
    out = []
    for a in agents:
        bad, why = grade(a)
        out.append({"name": a.get("name", "?"), "bad": bad, "why": why,
                    "tenants": len(a.get("tenants") or [])})
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    data = json.load(open(a.file, encoding="utf-8"))
    agents = data.get("agents", data) if isinstance(data, dict) else data
    rows = scan(agents)
    if a.json:
        print(json.dumps(rows, indent=2))
    else:
        for r in rows:
            mark = "!" if r["bad"] else " "
            print(f"{mark} {r['name']}: {r['why']}")
    bad = sum(1 for r in rows if r["bad"])
    if a.gate and bad:
        print(f"\n{bad} agent identity(ies) reach more than one tenant without acting for the requester.")
        sys.exit(1)

if __name__ == "__main__":
    main()
