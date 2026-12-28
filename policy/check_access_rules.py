#!/usr/bin/env python3
"""Does the rule against the short code really cover everything? Reads exported Conditional Access policies (Microsoft Graph, identity/conditionalAccess/policies).
Works on a file only. Changes nothing.

  check_access_rules.py policies.json --max-exceptions 5
"""
import argparse, json, sys


def holes(p, limit=5):
    """What is missing in one policy. An empty list means: this one closes the door."""
    c = p.get("conditions") or {}; u, a = c.get("users") or {}, c.get("applications") or {}; out = []
    if p.get("state") != "enabled": out.append("it only reports" if p.get("state") == "enabledForReportingButNotEnforced" else "it is switched off")
    if "block" not in ((p.get("grantControls") or {}).get("builtInControls") or []): out.append("it does not block")
    if u.get("includeUsers") != ["All"]: out.append("it is not for all users")
    if a.get("includeApplications") != ["All"]: out.append("it is not for all resources, so new computers can still be added")
    if a.get("excludeApplications"): out.append(f"{len(a['excludeApplications'])} resources are left out")
    t = c.get("clientAppTypes")
    if t and "all" not in t: out.append("it is only for some kinds of programs")
    for k, name in (("platforms", "platforms"), ("locations", "places"), ("devices", "devices"), ("signInRiskLevels", "risk levels"), ("userRiskLevels", "risk levels")):
        if c.get(k): out.append(f"it looks at {name} too, check what that leaves open")
    n = len(u.get("excludeUsers") or [])
    if n > limit: out.append(f"{n} people are left out")
    g = len(u.get("excludeGroups") or [])
    if g: out.append(f"{g} group{'s' * (g > 1)} left out: count the people in it")
    return out


def check(policies, limit=5):
    return [(p.get("displayName", "?"), holes(p, limit)) for p in policies if "deviceCodeFlow" in str(((p.get("conditions") or {}).get("authenticationFlows") or {}).get("transferMethods"))]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("file"); a.add_argument("--max-exceptions", type=int, default=5); a = a.parse_args()
    d = json.load(open(a.file, encoding="utf-8-sig")); rows = check(d.get("value", [d]) if isinstance(d, dict) else d, a.max_exceptions)
    for n, h in rows: print(("CLOSED " if not h else "LOOK   ") + n + "".join(f"\n         {x}" for x in h))
    if not rows: print("OPEN    No rule speaks about the short code.")
    sys.exit(0 if any(not [x for x in h if "count the people" not in x] for _, h in rows) else 1)


if __name__ == "__main__":
    main()
