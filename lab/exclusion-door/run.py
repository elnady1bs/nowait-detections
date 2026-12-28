#!/usr/bin/env python3
"""The exclusion that became the door, offline. A policy requires MFA for all
apps, with one app excluded. We evaluate three sign-ins against it, and against
the fixed policy that has no exclusion, and show which ones the controls reach.
Nothing authenticates; the "policy" is a small rule.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import os

# the live policy: require MFA for all apps, except the "legacy-reporting" app
POLICY_WITH_HOLE = {"require_mfa": True, "include_apps": "all", "exclude_apps": ["legacy-reporting"]}
POLICY_FIXED = {"require_mfa": True, "include_apps": "all", "exclude_apps": []}

def evaluate(policy, app):
    """Return what the sign-in to `app` must satisfy under `policy`."""
    if policy["include_apps"] == "all" and app not in policy["exclude_apps"]:
        return "MFA required" if policy["require_mfa"] else "granted, no MFA"
    return "granted, no MFA (excluded)"

def main():
    out = ["The exclusion that became the door", "=" * 40, ""]
    apps = ["mail", "finance", "legacy-reporting"]
    out.append("Policy: require MFA for all apps, except legacy-reporting")
    for app in apps:
        v = evaluate(POLICY_WITH_HOLE, app)
        mark = "   <-- the door" if "excluded" in v else ""
        out.append(f"    sign in to {app:16}: {v}{mark}")
    out.append("")
    out.append("The attacker signs in to legacy-reporting with a stolen password")
    out.append("and no MFA, then uses that token's session to reach further.")
    out.append("")
    out.append("Fixed policy: require MFA for all apps, no exclusion")
    for app in apps:
        out.append(f"    sign in to {app:16}: {evaluate(POLICY_FIXED, app)}")
    out.append("")
    out.append("Reading it")
    out.append("-" * 40)
    out.append("One excluded app is one door with no lock. The controls reach")
    out.append("every app except the one nobody reviews, and that is the one the")
    out.append("attacker uses. Removing the exclusion, or moving the exception to")
    out.append("its own narrow policy, closes the door without locking anyone out.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
