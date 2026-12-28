#!/usr/bin/env python3
"""Which GitHub repositories have borrowed our roles, and are any of them ones we
did not mean to trust? Reads CloudTrail AssumeRoleWithWebIdentity events and lists,
per role, each subject (repo and branch) that assumed it. With an allow-list it
flags the ones that are not on it. It reads a log and changes nothing.

  who_assumed_the_role.py cloudtrail.json
  who_assumed_the_role.py cloudtrail.json --allow repo:acme/shop

The sub claim lands in CloudTrail as the federated user's name, so this is the
one place you can see, after the fact, exactly which repo used a role. A role that
was open for months will show the honest users here; the day one line is a repo
you have never heard of, that is the tell.
"""
import argparse, json, sys

def load(path):
    t = open(path, encoding="utf-8-sig").read().strip()
    if t.startswith("["): data = json.loads(t)
    elif t.startswith("{"):
        d = json.loads(t); data = d.get("Records", [d])
    else:
        data = [json.loads(l) for l in t.splitlines() if l.strip()]
    return data

def _sub(e):
    # the GitHub sub shows up as the federated identity in a few shapes
    for path in (("userIdentity", "userName"),
                 ("userIdentity", "sessionContext", "sessionIssuer", "userName"),
                 ("requestParameters", "subjectFromWebIdentityToken")):
        x = e
        for k in path:
            x = x.get(k) if isinstance(x, dict) else None
            if x is None: break
        if isinstance(x, str) and x.startswith("repo:"):
            return x
    return None

def _role(e):
    rp = e.get("requestParameters") or {}
    return rp.get("roleArn") or rp.get("roleName") or "?"

def _repo(sub):
    body = sub[len("repo:"):]
    return body.split(":", 1)[0]  # owner/name, dropping the ref/environment

def look(events, allow=None):
    allow = set(allow or [])
    by = {}
    for e in events:
        if e.get("eventName") != "AssumeRoleWithWebIdentity": continue
        sub = _sub(e)
        if not sub: continue
        role = _role(e)
        by.setdefault(role, {}).setdefault(_repo(sub), {"subs": set(), "n": 0})
        by[role][_repo(sub)]["subs"].add(sub)
        by[role][_repo(sub)]["n"] += 1
    out = []
    for role, repos in by.items():
        rows = []
        for repo, info in sorted(repos.items()):
            ok = (not allow) or any(repo == a.removeprefix("repo:") or
                                    ("repo:" + repo) in allow for a in allow)
            rows.append({"repo": repo, "uses": info["n"],
                         "unexpected": bool(allow) and not ok,
                         "subs": sorted(info["subs"])[:3]})
        out.append({"role": role, "repos": rows,
                    "has_unexpected": any(r["unexpected"] for r in rows)})
    out.sort(key=lambda r: (not r["has_unexpected"], r["role"]))
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--allow", action="append", default=[], help="repo:owner/name you expect")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    res = look(load(a.log), a.allow)
    if a.json:
        print(json.dumps(res, indent=2)); return
    for role in res:
        print(role["role"])
        for r in role["repos"]:
            mark = "!" if r["unexpected"] else " "
            print(f"  {mark} {r['repo']:<32} {r['uses']} times")

if __name__ == "__main__":
    main()
