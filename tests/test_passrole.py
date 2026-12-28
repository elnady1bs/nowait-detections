from test_session import load
sc = load("hunting/passrole_scope.py")
ch = load("hunting/passrole_chain.py")
lab = load("lab/pass-the-role/run.py")

def test_resource_star_passrole_with_create_escalates():
    r = sc.grade({"name": "dev", "statements": [
        {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"], "Resource": "*"}]})
    assert r["escalates"] and any("Resource *" in f for f in r["flags"])

def test_scoped_passrole_is_clean():
    r = sc.grade({"name": "ok", "statements": [
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::1:role/build",
         "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}]})
    assert r["flags"] == [] and not r["escalates"]

def test_passrole_star_without_create_flags_but_not_escalates():
    r = sc.grade({"name": "p", "statements": [
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]})
    assert r["flags"] and not r["escalates"]

def test_chain_detects_pass_bigger_create_invoke():
    events = [
        {"userIdentity": "dev", "eventName": "PassRole", "caller_privilege": 2, "passed_role_privilege": 9,
         "requestParameters": {"roleArn": "arn:...:role/admin"}},
        {"userIdentity": "dev", "eventName": "CreateFunction"},
        {"userIdentity": "dev", "eventName": "InvokeFunction"},
        {"userIdentity": "other", "eventName": "PassRole", "caller_privilege": 5, "passed_role_privilege": 2,
         "requestParameters": {"roleArn": "r"}},
    ]
    hits = ch.look(events)
    assert len(hits) == 1 and hits[0]["caller"] == "dev"

def test_lab_star_escalates_scoped_refuses():
    assert lab.try_escalate("any", "admin-role") == 9
    assert lab.try_escalate("build-role", "admin-role") is None
    assert lab.try_escalate("build-role", "build-role") == 2
