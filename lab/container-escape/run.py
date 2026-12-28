#!/usr/bin/env python3
"""The container that walked out, offline. A pod with code in it tries to reach
the node, then the node's tokens, then the fleet. What changes across setups is
whether privilege was allowed (so the escape works at all), whether the node
identity is local, and whether tokens sit on the node disk. No real cluster: an
'escape' is a flag and 'tokens' is a count.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

PODS_ON_NODE = 40  # tokens the attacker could read after an escape


def attack(privilege_allowed, node_identity_local, tokens_on_disk):
    if not privilege_allowed:
        return {"escaped": False, "tokens": 0, "fleet": False,
                "note": "admission refused the privileged pod: no escape"}
    # escape succeeds when privilege is allowed
    tokens = (PODS_ON_NODE if tokens_on_disk else 0)
    # the fleet-wide spread needs the node identity to reach the cluster API
    fleet = not node_identity_local
    note = "escaped to the node"
    note += f"; read {tokens} tokens" if tokens else "; found no tokens on disk"
    note += "; deployed across the fleet" if fleet else "; node identity stayed local"
    return {"escaped": True, "tokens": tokens, "fleet": fleet, "note": note}


def main():
    out = ["The container that walked out", "=" * 32, "",
           "A pod tries to reach the node, its tokens, and then the fleet.", ""]
    setups = [
        ("Privileged allowed, node identity broad, tokens on disk", dict(privilege_allowed=True, node_identity_local=False, tokens_on_disk=True)),
        ("Restricted Pod Security Standard (no privilege)", dict(privilege_allowed=False, node_identity_local=False, tokens_on_disk=True)),
        ("Privileged allowed, but node identity is local", dict(privilege_allowed=True, node_identity_local=True, tokens_on_disk=True)),
        ("Privileged allowed, but tokens are kept off disk", dict(privilege_allowed=True, node_identity_local=True, tokens_on_disk=False)),
    ]
    for label, kw in setups:
        r = attack(**kw)
        out.append(label + ":")
        out.append(f"    escaped: {'yes' if r['escaped'] else 'no'}, tokens read: {r['tokens']}, fleet: {'yes' if r['fleet'] else 'no'}")
        out.append(f"    <-- {r['note']}")
        out.append(f"    -> {'FLEET GONE' if r['fleet'] else ('escaped, contained' if r['escaped'] else 'held at the door')}")
        out.append("")
    out += ["Reading it", "-" * 32,
            "Denying privilege at admission is the only setup where nothing",
            "escapes. A local node identity caps the escape to one node; keeping",
            "tokens off disk leaves the escape with little to steal. Deny the",
            "privilege first; the rest is for the pod you had to let keep it."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
