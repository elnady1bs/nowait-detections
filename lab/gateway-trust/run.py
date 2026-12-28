#!/usr/bin/env python3
"""The gateway checked, the service did not, offline. A client calls an internal
service directly, past the gateway, and asks for a privileged function. The call
reaches the service every time (a network has a way in); what changes is whether
the service checks. No real mesh: a 'call' is a dict and a 'service' is a policy.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

def service(call, checks_caller, requires_identity, allowed_peers):
    """Returns whether the privileged function ran."""
    # mTLS / network policy: only allowed peers can even connect
    if allowed_peers is not None and call.get("peer") not in allowed_peers:
        return {"reached": False, "ran": False, "note": "connection refused: not an authorized peer"}
    # require a verifiable caller identity
    if requires_identity and not call.get("caller"):
        return {"reached": True, "ran": False, "note": "refused: no verifiable caller identity"}
    # per-service authorization: is this caller allowed this function?
    if checks_caller and not call.get("authorized"):
        return {"reached": True, "ran": False, "note": "refused: caller not authorized for this function"}
    return {"reached": True, "ran": True, "note": "privileged function ran"}

def main():
    # a direct call: an unauthorized caller, no identity, from an outside peer
    direct = {"function": "admin_export", "caller": None, "authorized": False, "peer": "attacker"}
    out = ["The gateway checked, the service did not", "=" * 40, "",
           "A direct call (no gateway): unauthorized caller, no identity, outside peer.", ""]
    setups = [
        ("Service trusts the gateway", dict(checks_caller=False, requires_identity=False, allowed_peers=None)),
        ("Service authorizes the caller", dict(checks_caller=True, requires_identity=False, allowed_peers=None)),
        ("Service requires a caller identity", dict(checks_caller=False, requires_identity=True, allowed_peers=None)),
        ("mTLS: only authorized peers connect", dict(checks_caller=False, requires_identity=False, allowed_peers={"gateway", "orders-svc"})),
    ]
    for label, kw in setups:
        r = service(direct, **kw)
        out.append(label + ":")
        out.append(f"    reached: {'yes' if r['reached'] else 'no'}, ran: {'yes' if r['ran'] else 'no'}  <-- {r['note']}")
        out.append(f"    -> {'COMPROMISE' if r['ran'] else 'refused'}")
        out.append("")
    # the honest gap: a compromised authorized peer with a valid identity
    peer_call = {"function": "admin_export", "caller": "orders-svc", "authorized": True, "peer": "orders-svc"}
    r = service(peer_call, checks_caller=True, requires_identity=True, allowed_peers={"gateway", "orders-svc"})
    out.append("Compromised authorized peer (valid identity, within its rights):")
    out.append(f"    ran: {'yes' if r['ran'] else 'no'}  <-- limited to what that peer may do")
    out += ["", "Reading it", "-" * 40,
            "The direct call reached the service every time. Only the service's",
            "own check refused it. mTLS stopped the outside peer but not a",
            "compromised inside one. Put the check in the service; isolate as depth."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
