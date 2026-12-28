#!/usr/bin/env python3
"""Which identities in this AWS account belong to nobody, and what could a thief do with them? Reads two exports. No network, changes nothing.

  aws iam get-account-authorization-details > iam.json
  aws iam generate-credential-report && aws iam get-credential-report --query Content --output text | base64 -d > keys.csv
  identity_owners.py iam.json --keys keys.csv --days 90

An owner is a tag on the user or role. The names of the tag are your choice: --owner-tag owner --owner-tag team
"""
import argparse, csv, json, sys, urllib.parse
from datetime import datetime, timezone

many = lambda v: v if isinstance(v, list) else [v]
REACH = [("secretsmanager:getsecretvalue", "reads secrets"), ("ssm:getparameter", "reads parameters"), ("s3:getobject", "reads files"), ("lambda:getfunctionconfiguration", "reads settings of functions"), ("iam:createaccesskey", "makes new keys"), ("iam:passrole", "can hand out roles"), ("sts:assumerole", "can become other roles")]


def when(t):
    if not t or t in ("N/A", "no_information", "not_supported"): return None
    d = datetime.fromisoformat(str(t).replace("Z", "+00:00")); return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def doc(d): return json.loads(urllib.parse.unquote(d)) if isinstance(d, str) else d or {}


def hits(pattern, action):
    """Does this action pattern of a policy cover the action? A star may stand anywhere."""
    p, i = pattern.lower().split("*"), 0
    if len(p) == 1: return p[0] == action
    if not action.startswith(p[0]) or not action.endswith(p[-1]) or len(action) < len(p[0]) + len(p[-1]): return False
    i = len(p[0])
    for part in p[1:-1]:
        i = action.find(part, i)
        if i < 0: return False
        i += len(part)
    return i <= len(action) - len(p[-1])


def reach(docs):
    """What the allow lines give. Deny lines and conditions are not weighed, so this is the most it could be."""
    acts = [a for d in docs for s in many(d.get("Statement", [])) if s.get("Effect") == "Allow" for a in many(s.get("Action", []))]
    if "*" in acts: return ["everything"]
    return [n for a, n in REACH if any(hits(p, a) for p in acts)]


def outside(trust, me):
    """Other AWS accounts that may borrow the role, and if the trust looks at the address or only at a code."""
    out = []
    for s in many(doc(trust).get("Statement", [])):
        p = s.get("Principal", {})
        if s.get("Effect") != "Allow": continue
        names = ["*"] if p == "*" else many(p.get("AWS", [])) if isinstance(p, dict) else []
        keys = {k.lower() for t in (s.get("Condition") or {}).values() for k in t}
        for n in names:
            acc = n.split(":")[4] if n.startswith("arn:") else n
            if acc != me: out.append({"who": acc, "whole": n in ("*", acc) or n.endswith(":root"), "code": "sts:externalid" in keys, "place": bool(keys & {"aws:sourceip", "aws:sourcevpce", "aws:sourcevpc", "aws:vpcsourceip"})})
    return out


def look(iam, keys=(), days=90, tags=("owner",), now=None):
    now = now or datetime.now(timezone.utc); tags = {t.lower() for t in tags}; rows = []
    managed = {p["Arn"]: doc(v["Document"]) for p in iam.get("Policies", []) for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")}
    groups = {g["GroupName"]: g for g in iam.get("GroupDetailList", [])}
    def docs(x, inline): return [doc(p["PolicyDocument"]) for p in x.get(inline, [])] + [managed.get(p["PolicyArn"], {}) for p in x.get("AttachedManagedPolicies", [])]
    def owner(x): return next((t["Value"] for t in x.get("Tags", []) if t["Key"].lower() in tags and t["Value"].strip()), None)
    def add(kind, x, name, used, made, d, extra, ways): 
        age = lambda t: (now - t).days if t else None
        idle = age(used) if used else None; asleep = (idle is not None and idle > days) or (used is None and (age(made) or 0) > days)
        rows.append({"kind": kind, "name": name, "owner": owner(x), "idle": idle, "never": used is None, "asleep": asleep, "reach": reach(d), "notes": extra, "ways": ways})
    for r in iam.get("RoleDetailList", []):
        if r.get("Path", "").startswith(("/aws-service-role/", "/aws-reserved/")): continue
        out = outside(r.get("AssumeRolePolicyDocument"), r["Arn"].split(":")[4])
        notes = [f"account {o['who']} may borrow it" + (", every identity in it" if o["whole"] else "") + ("" if o["place"] else ", from any address") for o in out]
        add("role", r, r["RoleName"], when((r.get("RoleLastUsed") or {}).get("LastUsedDate")), when(r.get("CreateDate")), docs(r, "RolePolicyList"), notes, len(out))
    table = {k["user"]: k for k in keys}
    for u in iam.get("UserDetailList", []):
        k = table.get(u["UserName"], {}); live = [n for n in "12" if k.get(f"access_key_{n}_active") == "true"]
        if keys and not live and k.get("password_enabled") != "true": continue
        used = [when(k.get(f"access_key_{n}_last_used_date")) for n in live] + ([when(k.get("password_last_used"))] if k.get("password_enabled") == "true" else [])
        d = docs(u, "UserPolicyList") + [x for g in u.get("GroupList", []) if g in groups for x in docs(groups[g], "GroupPolicyList")]
        notes = [f"key {n} is {(now - t).days} days old" for n in live if (t := when(k.get(f"access_key_{n}_last_rotated")))] + (["two live keys: ask who made the second"] if len(live) == 2 else [])
        add("user", u, u["UserName"], max([t for t in used if t], default=None), when(u.get("CreateDate")), d, notes, len(live))
    for r in rows: r["score"] = 4 * bool(r["asleep"] and r["reach"]) + 2 * (r["owner"] is None) + 2 * bool(r["ways"] and r["reach"]) + len(r["reach"]) / 10 + (r["reach"] == ["everything"])
    return sorted(rows, key=lambda r: (-r["score"], r["name"]))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter); a.add_argument("iam"); a.add_argument("--keys"); a.add_argument("--days", type=int, default=90); a.add_argument("--owner-tag", action="append"); a.add_argument("--all", action="store_true", help="also print the ones that look fine"); a = a.parse_args()
    keys = list(csv.DictReader(open(a.keys, encoding="utf-8-sig"))) if a.keys else []
    rows = look(json.load(open(a.iam, encoding="utf-8-sig")), keys, a.days, a.owner_tag or ("owner",)); bad = 0
    for r in rows:
        word = "OFF FIRST" if r["asleep"] and r["reach"] else "ASK      " if r["owner"] is None or r["asleep"] else "fine     "
        if word.startswith("fine") and not a.all: continue
        bad += 1; print(f"{word} {r['kind']} {r['name']}\n            owner: {r['owner'] or 'nobody'}. last used: {'never seen' if r['never'] else str(r['idle']) + ' days ago'}.{' It ' + ', '.join(r['reach']) + '.' if r['reach'] and r['reach'] != ['everything'] else ' It can do everything.' if r['reach'] else ''}" + "".join(f"\n            {n}" for n in r["notes"]))
    print(f"\n{len(rows)} identities, {sum(r['owner'] is None for r in rows)} without an owner, {sum(r['asleep'] for r in rows)} not used for {a.days} days."); print("AWS remembers the use of a role for 400 days at most. Ask before you delete: switch off first, wait, then delete.")
    if not a.keys: print("Without --keys the age and use of access keys is unknown.")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
