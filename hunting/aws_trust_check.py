#!/usr/bin/env python3
"""Who may borrow this AWS role from GitHub Actions? Reads a role trust policy (JSON) and tries tokens against it. No network.

  aws iam get-role --role-name deploy --query Role.AssumeRolePolicyDocument > trust.json
  aws_trust_check.py trust.json --repo acme/shop --environment production

It understands StringEquals and StringLike on aud and sub. Other conditions are printed for you to read.
"""
import argparse, json, re, sys

HOST = "token.actions.githubusercontent.com"
many = lambda v: v if isinstance(v, list) else [v]


def like(pattern, value):
    return re.fullmatch("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern), value, re.S) is not None


def github(st):
    p = st.get("Principal", {})
    return st.get("Effect") == "Allow" and isinstance(p, dict) and any(str(f).endswith(HOST) for f in many(p.get("Federated", [])))


def allows(st, claims):
    """True or False, and the conditions that this script does not understand."""
    unknown = []
    for op, tests in (st.get("Condition") or {}).items():
        exact = op in ("StringEquals", "ForAnyValue:StringEquals"); wild = op in ("StringLike", "ForAnyValue:StringLike")
        for key, want in tests.items():
            name = key.lower().removeprefix(HOST + ":")
            if not (exact or wild) or name not in ("aud", "sub"):
                unknown.append(f"{op} {key} = {want}"); continue
            if not any((w == claims[name]) if exact else like(w, claims[name]) for w in many(want)):
                return False, unknown
    return True, unknown


def subjects(repo, env, ids):
    owner, name = repo.split("/")
    out = {}
    for label, o, n in [("", owner, name)] + ([(" (with ids)", f"{owner}@{ids[0]}", f"{name}@{ids[1]}")] if ids else []):
        base = f"repo:{o}/{n}"
        out["a job in the environment " + env + label] = (base + ":environment:" + env, True)
        out["a job on main, no environment" + label] = (base + ":ref:refs/heads/main", None)
        out["a new branch called probe-1" + label] = (base + ":ref:refs/heads/probe-1", False)
        out["a pull request" + label] = (base + ":pull_request", False)
        out["another repository of the same owner" + label] = (f"repo:{o}/other" + ("@1" if ids and label else "") + ":ref:refs/heads/main", False)
    out["a stranger"] = ("repo:stranger/x:ref:refs/heads/main", False)
    return out


def check(policy, repo, env="production", ids=None):
    rows, unknown = [], []
    st = [s for s in many(policy.get("Statement", [])) if github(s)]
    for who, (sub, good) in subjects(repo, env, ids).items():
        res = [allows(s, {"aud": "sts.amazonaws.com", "sub": sub}) for s in st]
        unknown += [u for _, x in res for u in x]
        rows.append({"who": who, "sub": sub, "in": any(r for r, _ in res), "good": good})
    return rows, sorted(set(unknown)), len(st)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("policy"); ap.add_argument("--repo", required=True, help="owner/name"); ap.add_argument("--environment", default="production"); ap.add_argument("--ids", help="owner id and repository id, as 123,456, for the new subject format")
    a = ap.parse_args()
    doc = json.load(open(a.policy)); doc = doc.get("AssumeRolePolicyDocument", doc)
    rows, unknown, n = check(doc, a.repo, a.environment, a.ids.split(",") if a.ids else None)
    if not n:
        print("This role does not trust GitHub Actions."); return 0
    for r in rows:
        print(f"{'IN ' if r['in'] else 'out'}  {r['who']}" + ("      <- should be out" if r["in"] and r["good"] is False else "      <- your own job stays out" if not r["in"] and r["good"] else ""))
    for u in unknown:
        print("read this one yourself: " + u)
    return 1 if any(r["in"] and r["good"] is False for r in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
