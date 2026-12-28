#!/usr/bin/env python3
"""The admin call that any user could make, offline. A user token calls an admin
endpoint. What changes across setups is whether the server checks the role,
whether the admin surface is reachable by a user token at all, and whether the
sensitive function needs step-up. No real API: a 'call' returns allowed or
refused, and 'reached' counts what a user could do.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os


def call(server_checks_role, admin_reachable, step_up_required, stepped_up=False):
    # can a user token even reach the admin handler?
    if not admin_reachable:
        return {"allowed": False, "note": "admin surface not reachable by a user token"}
    # does the server check the role?
    if server_checks_role:
        return {"allowed": False, "note": "server refused: caller is not an admin"}
    # the sensitive function may still need a fresh privileged session
    if step_up_required and not stepped_up:
        return {"allowed": False, "note": "reached the function, but step-up was required"}
    return {"allowed": True, "note": "admin function ran for a plain user token"}


def main():
    out = ["The admin call that any user could make", "=" * 40, "",
           "A plain user token calls POST /admin/users/self/role.", ""]
    setups = [
        ("No server role check, admin reachable", dict(server_checks_role=False, admin_reachable=True, step_up_required=False)),
        ("Server checks the role, default deny", dict(server_checks_role=True, admin_reachable=True, step_up_required=False)),
        ("Admin surface not reachable by a user token", dict(server_checks_role=False, admin_reachable=False, step_up_required=False)),
        ("Reachable, no role check, but step-up required", dict(server_checks_role=False, admin_reachable=True, step_up_required=True)),
    ]
    for label, kw in setups:
        r = call(**kw)
        out.append(label + ":")
        out.append(f"    -> {'PROMOTED (admin taken over)' if r['allowed'] else 'refused'}  <-- {r['note']}")
        out.append("")
    out += ["Reading it", "-" * 40,
            "Only a server-side role check, an unreachable admin surface, or",
            "step-up stops the call. Hiding the button does nothing: the API",
            "answers whoever calls it. Check the role on the server, default",
            "deny, and keep the worst functions behind step-up."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")


if __name__ == "__main__":
    main()
