import json, pathlib, subprocess, sys
from datetime import datetime, timezone
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
owners, secrets, role = load("hunting/identity_owners.py"), load("hunting/app_secrets.py"), load("hunting/role_story.py")
NOW = datetime(2026, 12, 28, tzinfo=timezone.utc); ME = "123456789012"
pol = lambda *a: [{"PolicyName": "p", "PolicyDocument": {"Statement": {"Effect": "Allow", "Action": list(a), "Resource": "*"}}}]


def r(name, trust, used=None, tags=(), acts=("s3:GetObject",), path="/"):
    return {"RoleName": name, "Path": path, "Arn": f"arn:aws:iam::{ME}:role/{name}", "CreateDate": "2024-01-01T00:00:00+00:00", "AssumeRolePolicyDocument": {"Statement": [{"Effect": "Allow", "Principal": trust, "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "x"}}}]}, "RolePolicyList": pol(*acts), "Tags": [{"Key": k, "Value": v} for k, v in tags], **({"RoleLastUsed": {"LastUsedDate": used}} if used else {})}


IAM = {"RoleDetailList": [r("app", {"Service": "ec2.amazonaws.com"}, "2026-12-27T00:00:00+00:00", [("Owner", "shop team")]), r("vendor", {"AWS": "arn:aws:iam::222222222222:root"}, acts=("secretsmanager:Get*", "s3:*")), r("aws", {"Service": "x"}, path="/aws-service-role/x/")],
       "UserDetailList": [{"UserName": "report-2023", "Arn": f"arn:aws:iam::{ME}:user/report-2023", "CreateDate": "2023-03-01T00:00:00+00:00", "GroupList": ["admins"]}, {"UserName": "gone", "Arn": f"arn:aws:iam::{ME}:user/gone"}],
       "GroupDetailList": [{"GroupName": "admins", "AttachedManagedPolicies": [{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}], "Policies": [{"Arn": "arn:aws:iam::aws:policy/AdministratorAccess", "PolicyVersionList": [{"IsDefaultVersion": False, "Document": {}}, {"IsDefaultVersion": True, "Document": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}]}
KEYS = [{"user": "report-2023", "password_enabled": "false", "access_key_1_active": "true", "access_key_1_last_rotated": "2023-03-01T00:00:00+00:00", "access_key_1_last_used_date": "2025-01-10T00:00:00+00:00", "access_key_2_active": "true", "access_key_2_last_rotated": "2026-12-20T00:00:00+00:00", "access_key_2_last_used_date": "N/A"}, {"user": "gone", "password_enabled": "false", "access_key_1_active": "false", "access_key_2_active": "false"}]


def test_owners():
    x = {i["name"]: i for i in owners.look(IAM, KEYS, now=NOW)}
    assert set(x) == {"app", "vendor", "report-2023"} and list(x)[-1] == "app"
    assert x["app"]["owner"] == "shop team" and not x["app"]["asleep"]
    assert x["vendor"]["owner"] is None and x["vendor"]["asleep"] and x["vendor"]["reach"] == ["reads secrets", "reads files"] and "every identity in it, from any address" in x["vendor"]["notes"][0]
    assert x["report-2023"]["reach"] == ["everything"] and x["report-2023"]["asleep"] and any("two live keys" in n for n in x["report-2023"]["notes"])


def test_patterns():
    assert owners.hits("s3:*", "s3:getobject") and owners.hits("s3:Get*", "s3:getobject") and owners.hits("*:GetObject", "s3:getobject") and owners.hits("*", "x")
    assert not owners.hits("s3:Put*", "s3:getobject") and not owners.hits("s3:getobject*x", "s3:getobject") and not owners.hits("s3:GetObjectAcl", "s3:getobject")


def test_app_secrets():
    c = lambda a, b: {"startDateTime": a, "endDateTime": b}
    apps = [{"appId": "A", "displayName": "HR sync", "passwordCredentials": [c("2025-01-01T00:00:00Z", "2027-01-01T00:00:00Z"), c("2026-12-20T00:00:00.1234567Z", "2028-12-20T00:00:00Z")], "owners": []},
            {"appId": "B", "displayName": "good", "keyCredentials": [c("2026-10-01T00:00:00Z", "2027-04-01T00:00:00Z")], "owners": [{"id": "1"}]}, {"appId": "C", "displayName": "expired", "passwordCredentials": [c("2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z")], "owners": []}]
    rows = secrets.look(apps, [{"appId": "b", "lastSignInActivity": {"lastSignInDateTime": "2026-12-27T00:00:00Z"}}], now=NOW)
    assert [x["name"] for x in rows] == ["HR sync"] and any("who added it" in w for w in rows[0]["why"]) and "no owner" in rows[0]["why"] and any("no sign-in" in w for w in rows[0]["why"])


def ev(time, name, key=None, ip="198.51.100.9", **p):
    return {"eventTime": f"2026-{time}Z", "eventName": name, "sourceIPAddress": ip, "userIdentity": {"accessKeyId": key, "accountId": ME}, "requestParameters": p}


def visit(time, key, ip="198.51.100.9", acc="222222222222", **k):
    return {**ev(time, "AssumeRole", ip=ip, roleArn=f"arn:aws:iam::{ME}:role/vendor", roleSessionName="s"), "userIdentity": {"accountId": acc, "arn": f"arn:aws:iam::{acc}:user/bot"}, "responseElements": {"credentials": {"accessKeyId": key}}, **k}


def test_role_story(tmp_path):
    good = [visit("06-01T10:00:00", "K0", "203.0.113.5"), ev("06-01T10:01:00", "GetObject", "K0", "203.0.113.5", bucketName="orders")]
    bad = [visit("10-14T10:00:00", "K1"), *[ev(f"10-14T10:0{i}:00", "GetSecretValue", "K1", secretId=f"db-{i}") for i in range(1, 7)], ev("10-14T10:08:00", "GetObject", "K1", bucketName="customers")]
    (tmp_path / "a.json").write_text(json.dumps({"Records": bad + good})); s = role.stories(role.read([tmp_path]), ["203.0.113.0/24"])
    assert [x["sure"] for x in s] == [False, True] and s[1]["gap"] == 135 and s[1]["secrets"] == 6 and s[1]["minutes"] == 5.0 and s[1]["buckets"] == ["customers"] and s[0]["files"] == 1
    assert role.stories([visit("10-14T10:00:00", "K", acc=ME)]) == [] and role.stories([visit("10-14T10:00:00", "K", errorCode="AccessDenied")]) == []
    assert not role.stories([visit("10-14T10:00:00", "K9")])[0]["sure"]  # a visit alone is a question


@pytest.mark.parametrize("name,event,want", [
    ("aws_secret_scanner_tries_keys.yml", {"eventName": "GetCallerIdentity", "userAgent": "TruffleHog"}, True), ("aws_secret_scanner_tries_keys.yml", {"eventName": "GetCallerIdentity", "userAgent": "aws-cli/2.15"}, False),
    ("aws_new_key_by_a_machine.yml", {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity.accessKeyId": "AKIAEXAMPLE"}, True), ("aws_new_key_by_a_machine.yml", {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity.accessKeyId": "AKIAEXAMPLE", "errorCode": "AccessDenied"}, False),
    ("aws_new_key_by_a_machine.yml", {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey", "userIdentity.accessKeyId": "ASIAEXAMPLE"}, False),
    ("entra_app_adds_a_secret.yml", {"OperationName": "Update application – Certificates and secrets management", "InitiatedBy": '{"app":{"displayName":"HR sync"}}'}, True), ("entra_app_adds_a_secret.yml", {"OperationName": "Update application – Certificates and secrets management", "InitiatedBy": '{"user":{"userPrincipalName":"a@example.com"}}'}, False),
    ("entra_app_adds_a_secret.yml", {"OperationName": "Update application", "InitiatedBy": '{"app":{}}'}, False)])
def test_rules(name, event, want): assert matches(rule(name), event) is want


def test_policies_and_lab():
    lab = load("lab/forgotten-key/run.py"); scp = json.loads((ROOT / "policy/no_new_keys.scp.json").read_text()); me = {"account": ME, "aws:PrincipalArn": f"arn:aws:iam::{ME}:user/x"}
    assert lab.allowed(scp, me, "iam:CreateAccessKey") is False and lab.allowed(scp, me, "cloudtrail:StopLogging") is False and lab.allowed(scp, me, "s3:GetObject") is None
    assert lab.allowed(scp, {**me, "aws:PrincipalArn": f"arn:aws:iam::{ME}:role/key-office"}, "iam:CreateAccessKey") is None
    pytest.importorskip("moto"); pytest.importorskip("boto3")
    assert [x[1:] for x in lab.run()] == [(True,) * 4, (True,) * 4, (False, False, True, True), (False, True, False, False), (True, True, True, False), (False,) * 4]
