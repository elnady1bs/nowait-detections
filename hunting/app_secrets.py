#!/usr/bin/env python3
"""Entra ID: which applications have no owner, a second secret, or a secret that somebody added last week? Reads exports of Microsoft Graph. Changes nothing.

  az rest --url 'https://graph.microsoft.com/v1.0/applications?$select=appId,displayName,passwordCredentials,keyCredentials&$expand=owners($select=id)&$top=999' > apps.json
  az rest --url 'https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities?$top=999' > used.json
  app_secrets.py apps.json --used used.json --new 14

Long lists come in pages: follow @odata.nextLink and give all files. A secret can also sit on the enterprise application, so export servicePrincipals in the same way.
The file has names and dates of secrets, never the secrets.
"""
import argparse, json, sys
from datetime import datetime, timezone


def when(t):
    if not t: return None
    t = str(t).replace("Z", "+00:00")
    if "." in t: a, b = t.split(".", 1); z = b.find("+"); t = a + (b[z:] if z >= 0 else "+00:00")
    d = datetime.fromisoformat(t); return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def look(apps, used=None, days=90, new=14, longest=365, now=None):
    now = now or datetime.now(timezone.utc); rows = []
    last = {u["appId"].lower(): when((u.get("lastSignInActivity") or {}).get("lastSignInDateTime")) for u in used or []}
    for a in apps:
        c = [("secret", x) for x in a.get("passwordCredentials") or []] + [("certificate", x) for x in a.get("keyCredentials") or []]
        live = [(k, x) for k, x in c if (e := when(x.get("endDateTime"))) and e > now]
        fresh = [(k, x) for k, x in live if (s := when(x.get("startDateTime"))) and (now - s).days < new]
        old = len(live) - len(fresh); seen = last.get(a["appId"].lower()); why = []
        if fresh and old: why.append((3, f"a new {fresh[0][0]} next to {old} older: who added it?"))
        elif fresh: why.append((1, f"a new {fresh[0][0]} in the last {new} days"))
        if live and not a.get("owners"): why.append((2, "no owner"))
        if live and used is not None and (seen is None or (now - seen).days > days): why.append((2, "no sign-in on record, and it still has a way in" if seen is None else f"last sign-in {(now - seen).days} days ago, and it still has a way in"))
        if len(live) > 1 and not fresh: why.append((1, f"{len(live)} ways in at the same time"))
        far = [k for k, x in live if k == "secret" and (s := when(x.get("startDateTime"))) and (when(x["endDateTime"]) - s).days > longest + 2]
        if far: why.append((1, f"a secret that lives longer than {longest} days"))
        if why: rows.append({"name": a.get("displayName"), "id": a["appId"], "why": [w for _, w in why], "score": sum(n for n, _ in why)})
    return sorted(rows, key=lambda r: -r["score"])


def load(files):
    out = []
    for f in files: d = json.load(open(f, encoding="utf-8-sig")); out += d["value"] if isinstance(d, dict) and "value" in d else d if isinstance(d, list) else [d]
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("apps", nargs="+"); a.add_argument("--used", nargs="+"); a.add_argument("--new", type=int, default=14); a.add_argument("--days", type=int, default=90); a = a.parse_args()
    rows = look(load(a.apps), load(a.used) if a.used else None, a.days, a.new)
    for r in rows: print(f"{'LOOK NOW' if r['score'] >= 5 else 'ASK     '} {r['name']}  ({r['id']})" + "".join(f"\n         {w}" for w in r["why"]))
    if not rows: print("Nothing stands out. Check that the export had all pages.")
    sys.exit(1 if rows else 0)


if __name__ == "__main__":
    main()
