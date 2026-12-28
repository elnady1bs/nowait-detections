#!/usr/bin/env python3
"""Entra ID: which strange apps did our people say yes to, and what may these apps read? Reads two exports of Microsoft Graph. Changes nothing.

  az rest --url 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants?$top=999' > yes.json
  az rest --url 'https://graph.microsoft.com/v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId,verifiedPublisher,accountEnabled,replyUrls&$top=999' > apps.json
  app_yes_list.py yes.json --apps apps.json --tenant YOUR-TENANT-ID --names Adobe DocuSign SharePoint

Long lists come in pages: follow @odata.nextLink and give all files. --names: products that you really use. An app that looks like one of them but is written with other letters is reported first.
A big number of points is a reason to look, not a proof. Many honest apps have no checked publisher.
"""
import argparse, collections, json, sys, unicodedata

MICROSOFT = {"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}
ROOTS = ("Mail.", "MailboxSettings.", "Contacts.", "People.", "Files.", "Notes.", "Sites.", "Chat.", "ChannelMessage.", "EWS.", "EAS.", "IMAP.", "POP.", "SMTP.", "full_access", "Directory.AccessAsUser", "user_impersonation")
QUIET = ("Mail.ReadBasic",)
TWIN = str.maketrans("0135а" + "еорсухіѕјԁвнкмтпгЅАВЕКМНОРСТХІ", "oiesa" + "eopcyxisjdbhkmtnrsabekmhopctxi")
risky = lambda scope: [s for s in (scope or "").split() if s.lower().startswith(tuple(r.lower() for r in ROOTS)) and not s.startswith(QUIET)]


def plain(name):
    """the letters as a person sees them: zero is o, and the Cyrillic e is e"""
    t = "".join(c for c in unicodedata.normalize("NFKD", name or "") if not unicodedata.combining(c) and unicodedata.category(c) != "Cf"); return "".join(c for c in t.translate(TWIN).lower() if c.isalnum())


def look(grants, apps, tenant="", names=()):
    A = {a["id"]: a for a in apps}; G = collections.defaultdict(lambda: {"people": set(), "all": False, "scopes": set()}); out = []
    for g in grants: x = G[g["clientId"]]; x["scopes"] |= set((g.get("scope") or "").split()); x["all"] = x["all"] or g.get("consentType") == "AllPrincipals"; x["people"] |= {g["principalId"]} if g.get("principalId") else set()
    for i, x in G.items():
        a = A.get(i, {}); home = str(a.get("appOwnerOrganizationId") or "").lower(); name = a.get("displayName") or "(not in the list of apps)"
        if home in MICROSOFT or (tenant and home == tenant.lower()): continue
        r = risky(" ".join(x["scopes"])); why, n = [], 0; checked = bool((a.get("verifiedPublisher") or {}).get("verifiedPublisherId")); seen = plain(name)
        for real in names:
            if plain(real) in seen and real.lower() not in name.lower(): why.append(f"looks like “{real}”, but it is written with other letters"); n += 5
        if r: why.append("may use " + ", ".join(sorted(r))); n += 2
        if r and "offline_access" in x["scopes"]: why.append("and keeps this when nobody is signed in"); n += 1
        if not checked: why.append("the publisher was not checked"); n += 1
        if r and not x["all"] and len(x["people"]) <= 2: why.append(f"only {len(x['people'])} {'person' if len(x['people']) == 1 else 'people'} said yes"); n += 1
        if r and x["all"]: why.append("an admin said yes for everybody"); n += 1
        if a.get("accountEnabled") is False: why, n = ["switched off already. The old yes is still in the list"], 0
        if n >= 2 or a.get("accountEnabled") is False: out.append({"name": name, "id": a.get("appId", i), "why": why, "points": n, "people": len(x["people"])})
    return sorted(out, key=lambda o: -o["points"])


def load(files):
    out = []
    for f in files: d = json.load(open(f, encoding="utf-8-sig")); out += d["value"] if isinstance(d, dict) and "value" in d else d if isinstance(d, list) else [d]
    return out


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("yes", nargs="+"); a.add_argument("--apps", nargs="+", required=True); a.add_argument("--tenant", default=""); a.add_argument("--names", nargs="*", default=[]); a = a.parse_args()
    rows = look(load(a.yes), load(a.apps), a.tenant, a.names)
    for r in rows: print(f"{'LOOK NOW' if r['points'] >= 5 else 'ASK     ' if r['points'] else 'off     '} {r['name']}  ({r['id']})" + "".join(f"\n         {w}" for w in r["why"]))
    if not rows: print("Nothing stands out. Check that both exports had all pages.")
    sys.exit(1 if any(r["points"] for r in rows) else 0)


if __name__ == "__main__": main()
