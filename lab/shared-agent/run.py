#!/usr/bin/env python3
"""One request, two agents: the pooled deputy and the scoped broker. This is the
attack, offline and defensive. A user of tenant "acme" asks the agent for an
invoice that belongs to tenant "globex". The pooled agent holds an identity that
reaches both, so it answers. The scoped broker acts on behalf of the asker, with
the asker's own permissions, so it refuses. Nothing is fetched; the "data" is a
small table.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

# a tiny two-tenant store: resource -> owning tenant
STORE = {
    "invoices/acme-01": "acme",
    "invoices/acme-02": "acme",
    "invoices/globex-01": "globex",   # not acme's
}
# who may read what: the asker is a normal acme user
ACME_USER_CAN = {"acme"}

def pooled_agent(requester_tenant, resource):
    """Holds a broad identity that reaches every tenant. It checks that the
    resource exists and that its own identity may read it, which is always true,
    and never checks the requester."""
    owner = STORE.get(resource)
    if owner is None:
        return "not found", None
    return "answered", owner  # the deputy's ambient authority opens it

def scoped_broker(requester_tenant, requester_can, resource):
    """Acts on behalf of the requester: it uses the requester's own permission,
    re-checked here, not a pooled identity."""
    owner = STORE.get(resource)
    if owner is None:
        return "not found", None
    if owner not in requester_can:
        return "refused: not the requester's tenant", owner
    return "answered", owner

def main():
    out = ["One request, two agents", "=" * 40, ""]
    asker, target = "acme", "invoices/globex-01"
    out.append(f'A user of tenant "{asker}" asks for {target} (owned by globex).')
    out.append("")
    verb, owner = pooled_agent(asker, target)
    out.append(f"Pooled agent (one broad identity over both tenants):")
    out.append(f"    {verb}  <-- returns {owner}'s invoice to an {asker} user" if verb == "answered"
               else f"    {verb}")
    out.append("")
    verb2, owner2 = scoped_broker(asker, ACME_USER_CAN, target)
    out.append(f"Scoped broker (acts on behalf of the {asker} user, their rights):")
    out.append(f"    {verb2}  <-- the asker has no right to globex")
    out.append("")
    out.append("The asker's own request, for their own invoice, still works:")
    v3, o3 = scoped_broker(asker, ACME_USER_CAN, "invoices/acme-01")
    out.append(f"    broker on invoices/acme-01: {v3}")
    out.append("")
    out.append("Reading it")
    out.append("-" * 40)
    out.append("The pooled agent never asked whose request it was serving; it")
    out.append("asked only whether it, the agent, could reach the data, and it")
    out.append("could reach everyone's. The broker carried the asker's own")
    out.append("permission to the data and re-checked it, so the cross-tenant")
    out.append("read failed while the asker's real work still went through. The")
    out.append("fix is to make the agent act for the requester, not as itself.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
