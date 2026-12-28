import pathlib
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
gate = load("policy/role_trust_is_scoped.py")
hunt = load("hunting/who_assumed_the_role.py")
lab = load("lab/role-any-repo/run.py")
H = "token.actions.githubusercontent.com"


def pol(cond):
    return {"Statement": [{"Effect": "Allow",
            "Principal": {"Federated": f"arn:aws:iam::1:oidc-provider/{H}"},
            "Action": "sts:AssumeRoleWithWebIdentity", "Condition": cond}]}


def test_no_sub_is_worst():
    r = gate.look(pol({"StringEquals": {H + ":aud": "sts.amazonaws.com"}}))
    assert r["worst"] == 5 and r["trusts_github"]


def test_org_wildcard_fails():
    assert gate.look(pol({"StringLike": {H + ":sub": "repo:acme/*"}}))["worst"] == 4
    assert gate.look(pol({"StringLike": {H + ":sub": "repo:acme/*:*"}}))["worst"] == 4


def test_bare_star_is_worst():
    assert gate.look(pol({"StringLike": {H + ":sub": "*"}}))["worst"] == 5


def test_branch_wildcard_warns():
    assert gate.look(pol({"StringLike": {H + ":sub": "repo:acme/shop:*"}}))["worst"] == 2
    assert gate.look(pol({"StringLike": {H + ":sub": "repo:acme/shop:pull_request"}}))["worst"] == 2


def test_scoped_passes():
    r = gate.look(pol({"StringEquals": {H + ":sub": "repo:acme/shop:ref:refs/heads/main"}}))
    assert r["worst"] == 0
    r = gate.look(pol({"StringEquals": {H + ":sub": "repo:acme/shop:environment:prod"}}))
    assert r["worst"] == 0


def test_not_github_role():
    r = gate.look({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}}]})
    assert not r["trusts_github"] and r["worst"] == 0


def test_assume_role_document_wrapper():
    doc = {"AssumeRolePolicyDocument": pol({"StringEquals": {H + ":aud": "sts.amazonaws.com"}})}
    assert gate.look(doc)["worst"] == 5


def ct(sub, role="arn:aws:iam::1:role/deploy"):
    return {"eventName": "AssumeRoleWithWebIdentity",
            "requestParameters": {"roleArn": role, "subjectFromWebIdentityToken": sub}}


def test_hunt_lists_repos():
    events = [ct("repo:acme/shop:ref:refs/heads/main")] * 3 + [ct("repo:acme/other:pull_request")]
    r = hunt.look(events)
    assert len(r) == 1
    repos = {x["repo"]: x for x in r[0]["repos"]}
    assert repos["acme/shop"]["uses"] == 3 and "acme/other" in repos


def test_hunt_flags_off_allowlist():
    events = [ct("repo:acme/shop:ref:refs/heads/main"), ct("repo:stranger/x:ref:refs/heads/main")]
    r = hunt.look(events, allow=["repo:acme/shop"])
    repos = {x["repo"]: x for x in r[0]["repos"]}
    assert repos["acme/shop"]["unexpected"] is False
    assert repos["stranger/x"]["unexpected"] is True
    assert r[0]["has_unexpected"]


def test_hunt_ignores_other_events():
    assert hunt.look([{"eventName": "GetCallerIdentity"}]) == []


def test_lab_door_matches_gate():
    # the lab's door test agrees with the gate on the two extremes
    aud_only = lab.policy({H + ":aud": "sts.amazonaws.com"} if False else {"StringEquals": {H + ":aud": "sts.amazonaws.com"}})
    assert lab.accepts(aud_only, "repo:stranger/x:ref:refs/heads/main") is True
    scoped = lab.policy({"StringEquals": {H + ":aud": "sts.amazonaws.com", H + ":sub": "repo:acme/shop:ref:refs/heads/main"}})
    assert lab.accepts(scoped, "repo:stranger/x:ref:refs/heads/main") is False
    assert lab.accepts(scoped, "repo:acme/shop:ref:refs/heads/main") is True
