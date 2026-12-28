#!/usr/bin/env python3
"""Entra ID: who in our company may let a strange app in? Reads two settings as files. Changes nothing.

  az rest --url 'https://graph.microsoft.com/v1.0/policies/authorizationPolicy' > rules.json
  az rest --url 'https://graph.microsoft.com/v1.0/policies/adminConsentRequestPolicy' > ask.json
  who_may_say_yes.py rules.json --ask ask.json

A change of this setting is only for new apps. What people said yes to before stays: hunting/app_yes_list.py shows it.
"""
import argparse, json, sys

SELF = "managepermissiongrantsforself."
KNOWN = {"microsoft-user-default-legacy": (3, "Everybody may say yes to every app, for everything that needs no admin. That includes the mail"),
         "microsoft-user-default-recommended": (1, "Microsoft decides what people may say yes to, and changes the list. Most rights for mail, files and chats need an admin today"),
         "microsoft-user-default-low": (0, "People may say yes to checked publishers, for the small rights that you choose"),
         "microsoft-user-default-consent-apps": (1, "Well-known mail programs are allowed for everybody")}


def look(rules, ask=None):
    r = rules.get("defaultUserRolePermissions") or {}; ids = r.get("permissionGrantPoliciesAssigned") or rules.get("permissionGrantPolicyIdsAssignedToDefaultUserRole") or []
    mine = [i[len(SELF):] for i in ids if i.lower().startswith(SELF)]; out = [KNOWN.get(i.lower(), (2, f"Your own rule “{i}” decides. Read it: does it allow Mail, Files or Chat?")) for i in mine] or [(0, "Nobody may say yes alone")]
    if rules.get("allowUserConsentForRiskyApps"): out.append((3, "People may even say yes when Microsoft finds the app risky"))
    if ask is not None and not ask.get("isEnabled"): out.append((2 if not mine else 1, "People cannot ask an admin. They will use a private account or call somebody"))
    if ask and ask.get("isEnabled") and not ask.get("reviewers"): out.append((2, "People can ask, but nobody gets the question"))
    return sorted(out, key=lambda x: -x[0])


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("rules"); a.add_argument("--ask"); a = a.parse_args(); rd = lambda f: json.load(open(f, encoding="utf-8-sig"))
    rows = look(rd(a.rules), rd(a.ask) if a.ask else None)
    for n, t in rows: print(("ok      ", "read    ", "CHECK   ", "OPEN    ")[n] + t)
    sys.exit(1 if rows[0][0] > 1 else 0)


if __name__ == "__main__": main()
