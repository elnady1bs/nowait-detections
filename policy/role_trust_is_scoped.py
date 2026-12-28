#!/usr/bin/env python3
"""Does this AWS role trust a whole organisation, or one repository? Reads a role
trust policy (JSON) and fails when the GitHub subject is missing or too broad. It
reads a file and sends real requests to nothing.

  aws iam get-role --role-name deploy --query Role.AssumeRolePolicyDocument > trust.json
  role_trust_is_scoped.py trust.json
  role_trust_is_scoped.py trust.json --gate       exit 1 if the role is too open (for CI)

The audience (aud) is the same for every AWS customer, so it is not an access
control on its own. The subject (sub) is. We flag three shapes:
  - no sub condition at all          -> any repository on GitHub can assume it
  - sub is repo:org/* (org-wide)     -> any repository in the org, a spoof too
  - sub ends in :* (branch-wild)     -> any branch or pull request of that repo
A sub pinned to repo:org/repo:ref:refs/heads/main or :environment:prod passes.
"""
import argparse, json, sys

HOST = "token.actions.githubusercontent.com"
many = lambda v: v if isinstance(v, list) else [v]

def _is_github(st):
    p = st.get("Principal", {})
    return st.get("Effect") == "Allow" and isinstance(p, dict) and \
        any(str(f).endswith(HOST) for f in many(p.get("Federated", [])))

def _subs(st):
    """Every sub pattern this statement checks, across StringEquals/StringLike."""
    out = []
    for op, tests in (st.get("Condition") or {}).items():
        for key, want in tests.items():
            if key.lower().removeprefix(HOST + ":") == "sub":
                out += [(op, w) for w in many(want)]
    return out

def _auds(st):
    out = []
    for op, tests in (st.get("Condition") or {}).items():
        for key, want in tests.items():
            if key.lower().removeprefix(HOST + ":") == "aud":
                out += many(want)
    return out

def grade(pattern):
    """How open is one sub pattern? Returns (score, why). Higher is worse."""
    p = pattern
    # org-wide: the slug after the owner is a bare star, e.g. repo:org/*
    body = p[len("repo:"):] if p.startswith("repo:") else p
    owner_rest = body.split("/", 1)
    if p == "*" or p == "repo:*":
        return 5, "the subject is a bare star: any repository on GitHub"
    if len(owner_rest) == 2 and owner_rest[1].split(":", 1)[0] in ("*", ""):
        return 4, f"org-wide ({p}): any repository in the org, a spoof repo too"
    if p.endswith(":*") or ":ref:refs/heads/*" in p or ":pull_request" in p:
        return 2, f"branch-wide ({p}): any branch or pull request of this repo"
    return 0, f"scoped ({p})"

def look(policy):
    policy = policy.get("AssumeRolePolicyDocument", policy)
    out = []
    gh = [s for s in many(policy.get("Statement", [])) if _is_github(s)]
    for st in gh:
        subs = _subs(st)
        if not subs:
            out.append({"score": 5, "why": "no sub condition: any repository on GitHub can assume this role",
                        "aud_only": bool(_auds(st))})
            continue
        for op, pat in subs:
            sc, why = grade(pat)
            # a StringEquals on an exact sub is tightest; StringLike widens stars
            if op in ("StringEquals", "ForAnyValue:StringEquals") and "*" not in pat:
                sc, why = 0, f"scoped, exact ({pat})"
            out.append({"score": sc, "why": why, "aud_only": False})
    out.sort(key=lambda r: -r["score"])
    return {"trusts_github": bool(gh), "findings": out,
            "worst": max((r["score"] for r in out), default=0)}

def load(path):
    return json.load(open(path, encoding="utf-8-sig"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("policy")
    ap.add_argument("--gate", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    r = look(load(a.policy))
    if a.json:
        print(json.dumps(r, indent=2)); 
    elif not r["trusts_github"]:
        print("This role does not trust GitHub Actions.")
    else:
        for f in r["findings"]:
            mark = "!" if f["score"] >= 4 else ("~" if f["score"] >= 2 else "ok")
            print(f"{mark:>2} {f['why']}")
    if a.gate and r["worst"] >= 4:
        sys.exit(1)

if __name__ == "__main__":
    main()
