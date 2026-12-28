#!/usr/bin/env python3
"""The default account with Editor rights, offline. A foothold on a VM reads a
token from the metadata server; the token belongs to whatever account is attached
to the VM. We model three setups: the default account with Editor on the project,
a named least-privilege account, and the default account with the metadata
endpoint blocked from the workload. No real Google Cloud: a 'token' is the set of
things its account may do, and the metadata server is a dict.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

# what each identity's token can reach (a tiny model of project-wide Editor vs a scoped account)
EDITOR = {"enumerate", "create_key", "read_buckets", "delete"}
SCOPED = {"read_own_bucket"}

def metadata_token(attached_account, blocked):
    """The metadata server hands the attached account's token to a process on the
    box, unless the workload is blocked from reaching the endpoint."""
    if blocked:
        return None
    return {"default": EDITOR, "named": SCOPED}.get(attached_account, set())

def foothold(attached_account, blocked):
    token = metadata_token(attached_account, blocked)
    if token is None:
        return {"token": False, "owned_project": False, "note": "no token: stays one box"}
    owned = {"enumerate", "create_key", "read_buckets"} <= token
    return {"token": True, "can": sorted(token), "owned_project": owned,
            "note": "owns the project" if owned else "token can do almost nothing"}

def main():
    out = ["The default account with Editor rights", "=" * 40, "",
           "A foothold on a VM asks the metadata server for the attached account's token.", ""]
    cases = [("default", False, "Default account (Editor on project), metadata reachable"),
             ("named", False, "Named least-privilege account, metadata reachable"),
             ("default", True, "Default account, metadata endpoint blocked from the workload")]
    for acct, blocked, label in cases:
        r = foothold(acct, blocked)
        out.append(label + ":")
        if not r["token"]:
            out.append("    metadata read -> refused, no token  <-- " + r["note"])
        else:
            out.append(f"    metadata read -> token can: {', '.join(r['can'])}")
            out.append(f"    result -> {'OWNS THE PROJECT' if r['owned_project'] else 'dead end'}  <-- {r['note']}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "The foothold reads a token the same way every time. What changes is",
            "the identity attached to the VM. The default account carries Editor,",
            "so the token owns the project. A named least-privilege account makes",
            "the same token a dead end. Blocking the metadata endpoint stops the",
            "read, but on a box that still runs as Editor it only delays it.",
            "Fix the identity first; protect the token second."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
