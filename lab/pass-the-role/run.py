#!/usr/bin/env python3
"""The small role that passed a big one, offline. A developer principal holds
iam:PassRole plus lambda create and invoke. We model what happens when its
PassRole is scoped two ways: to any role, and to one narrow role. No real AWS: a
'role' is a name with a privilege rank.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

ROLES = {"admin-role": 9, "readonly-role": 1, "build-role": 2}
DEVELOPER_PRIV = 2  # the caller's own level

def try_escalate(passrole_scope, target_role):
    """passrole_scope: 'any' or a specific role name. Returns the privilege the
    attacker ends up running as, or None if refused."""
    if passrole_scope != "any" and passrole_scope != target_role:
        return None  # scoped PassRole refuses a role not in scope
    # create a Lambda with target_role and invoke it: run at that role's privilege
    return ROLES.get(target_role)

def main():
    out = ["The small role that passed a big one", "=" * 40, ""]
    out.append(f"The developer runs at privilege {DEVELOPER_PRIV}. It wants admin (9).")
    out.append("")
    out.append("With iam:PassRole on Resource * (any role):")
    got = try_escalate("any", "admin-role")
    out.append(f"    passes admin-role into a Lambda, invokes it -> runs at {got}  <-- escalated to admin")
    out.append("")
    out.append("With iam:PassRole scoped to build-role only:")
    got2 = try_escalate("build-role", "admin-role")
    out.append(f"    tries to pass admin-role -> {'refused: not in scope' if got2 is None else got2}")
    got3 = try_escalate("build-role", "build-role")
    out.append(f"    passes build-role (its own level) -> runs at {got3}  <-- no gain")
    out += ["", "Reading it", "-" * 40,
            "PassRole does not give the caller the role's power directly. It",
            "gives it to a service the caller creates and invokes, which is the",
            "same thing. On Resource *, the small role passed admin to a Lambda",
            "and became admin. Scoped to one role no bigger than itself, there",
            "was nothing to gain. The fix is to scope PassRole to named roles."]
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
