#!/usr/bin/env python3
"""Build the same role five ways and see which repositories can walk in. This is
the whole of the attack, done offline and defensively: it writes five trust
policies, runs the scope gate on each, and asks a would-be spoof repo whether its
OIDC token would be accepted. It mints no token and calls no cloud.

Run:  python3 run.py     (writes results-2026-12-28.txt)
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "policy"))
sys.path.insert(0, os.path.join(ROOT, "hunting"))
import importlib.util

def load(rel):
    p = os.path.join(ROOT, rel)
    s = importlib.util.spec_from_file_location(rel.replace("/", "_"), p)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m

gate = load("policy/role_trust_is_scoped.py")
checker = load("hunting/aws_trust_check.py")
H = "token.actions.githubusercontent.com"

def policy(cond):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": f"arn:aws:iam::123456789012:oidc-provider/{H}"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": cond}]}

CASES = {
 "1. aud only, no sub":        {"StringEquals": {H + ":aud": "sts.amazonaws.com"}},
 "2. org wildcard repo:acme/*":{"StringEquals": {H + ":aud": "sts.amazonaws.com"},
                                "StringLike": {H + ":sub": "repo:acme/*"}},
 "3. branch wildcard :*":      {"StringEquals": {H + ":aud": "sts.amazonaws.com"},
                                "StringLike": {H + ":sub": "repo:acme/shop:*"}},
 "4. scoped to main":          {"StringEquals": {H + ":aud": "sts.amazonaws.com",
                                H + ":sub": "repo:acme/shop:ref:refs/heads/main"}},
 "5. scoped, immutable ids":   {"StringEquals": {H + ":aud": "sts.amazonaws.com",
                                H + ":sub": "repo:acme@111/shop@222:ref:refs/heads/main"}},
}

# the people who might try the door
WHO = {
 "our own job on main":    "repo:acme/shop:ref:refs/heads/main",
 "our own PR":             "repo:acme/shop:pull_request",
 "another repo, same org": "repo:acme/secrets-exfil:ref:refs/heads/main",
 "a spoof repo, same name, new org": "repo:attacker/shop:ref:refs/heads/main",
 "a stranger's repo":      "repo:stranger/x:ref:refs/heads/main",
}

def accepts(pol, sub):
    st = [s for s in checker.many(pol["Statement"]) if checker.github(s)]
    return any(checker.allows(s, {"aud": "sts.amazonaws.com", "sub": sub})[0] for s in st)

def main():
    out = ["Build the same role five ways: who can walk in?",
           "=" * 56,
           "The gate reads the policy. The door test asks each repo whether its",
           "OIDC token would be accepted. No token is minted; this is offline.", ""]
    for name, cond in CASES.items():
        pol = policy(cond)
        g = gate.look(pol)
        worst = g["worst"]
        verdict = "FAILS the gate" if worst >= 4 else ("warn" if worst >= 2 else "passes")
        out.append(f"{name}")
        out.append(f"  gate: {verdict} (worst score {worst}) -- {g['findings'][0]['why']}")
        walked = [who for who, sub in WHO.items() if accepts(pol, sub)]
        out.append(f"  can walk in: {', '.join(walked) if walked else 'nobody'}")
        out.append("")
    out.append("Reading it")
    out.append("-" * 56)
    out.append("Case 1 lets a stranger in. Case 2 lets any repo in the org in,")
    out.append("including one an attacker makes. Case 3 still lets our own PR in,")
    out.append("which is a smaller door but a real one. Cases 4 and 5 let in only")
    out.append("our main branch; the immutable ids in case 5 also survive a repo")
    out.append("being deleted and its name taken by someone else.")
    text = "\n".join(out)
    print(text)
    open(os.path.join(HERE, "results-2026-12-28.txt"), "w").write(text + "\n")

if __name__ == "__main__":
    main()
