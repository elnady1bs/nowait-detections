import datetime, json, pathlib
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
pace, budget, stop, lab = load("hunting/pace_story.py"), load("hunting/time_budget.py"), load("policy/stop_or_call.py"), load("lab/race/run.py")
T0 = datetime.datetime(2026, 12, 1, 10, tzinfo=datetime.timezone.utc)
ev = lambda s, name, who="web", err=None, **k: {"eventTime": (T0 + datetime.timedelta(seconds=s)).isoformat().replace("+00:00", "Z"), "eventSource": "iam.amazonaws.com", "eventName": name, "userIdentity": {"arn": f"arn:aws:iam::1:user/{who}", **k}, "sourceIPAddress": "203.0.113.9", **({"errorCode": err} if err else {})}


def test_agent_pace():
    E = [ev(i * 5, f"List{i}", err="AccessDenied" if i in (3, 7, 9) else None) for i in range(20)]
    s = pace.stories(E)[0]; assert s["sure"] and s["new"] >= 15 and s["turns"] == 3
    assert not pace.stories(E, old=E)[0]["sure"]  # the same list each day is a normal program


def test_normal_programs_and_people():
    copy = [ev(i * 0.2, "GetObject", "backup") for i in range(500)]; person = [ev(i * 40, f"Describe{i}", "sara") for i in range(30)]
    assert not any(s["sure"] or s["new"] >= 15 for s in pace.stories(sorted(copy + person, key=lambda e: e["eventTime"])))
    assert pace.stories([ev(0, "ListUsers", invokedBy="x.amazonaws.com")]) == []


def test_new_key_makes_it_sure():
    s = pace.stories([ev(i * 5, f"List{i}") for i in range(16)] + [ev(90, "CreateAccessKey")])[0]; assert s["sure"] and s["made"] == ["iam:CreateAccessKey"]


def test_budget(tmp_path):
    assert [m for m, _ in budget.passed(13)] == [0.17, 5, 8, 12.7] and not budget.passed(0.1) and [c[0] for c in budget.CASES] == sorted(c[0] for c in budget.CASES)
    f = tmp_path / "a.csv"; f.write_text("first_action,alarm,opened,stopped\n2026-12-01T10:00:00Z,2026-12-01T10:10:00Z,2026-12-01T10:30:00Z,2026-12-01T11:00:00Z\n2026-12-02T10:00:00Z,2026-12-02T10:10:00Z,,\n")
    n, k, r = budget.from_csv(f); assert (n, k, r["all"], r["until the stop"]) == (2, 1, 60, 30)


def test_stop_or_call():
    R = json.loads((ROOT / "policy/may_a_machine_stop_it.example.json").read_text()); a = lambda x, day="2026-12-28": stop.answer(x, R, day)[0]
    assert not stop.check(R) and a("arn:aws:iam::1:role/web-shop") == "stop" and a("arn:aws:sts::1:assumed-role/web-shop/i-0") == "stop" and a("arn:aws:iam::1:user/report") == "stop"
    assert a("arn:aws:iam::1:role/payment-api") == "call" and a("arn:aws:iam::1:role/nobody-knows") == "call" and a("arn:aws:iam::1:role/web-shop", "2028-01-01") == "call" and stop.check([{"match": "x"}])


def test_session_policy_is_the_known_one():
    s = json.loads((ROOT / "policy/stop_open_sessions.example.json").read_text())["Statement"][0]; assert s["Effect"] == "Deny" and "aws:TokenIssueTime" in s["Condition"]["DateLessThan"]


@pytest.mark.parametrize("name,event,want", [
    ("aws_trap_secret_touched.yml", {"eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "requestParameters.secretId": "prod/old-admin-key"}, True), ("aws_trap_secret_touched.yml", {"eventSource": "secretsmanager.amazonaws.com", "eventName": "GetSecretValue", "requestParameters.secretId": "prod/mail"}, False),
    ("aws_ai_log_checked_or_removed.yml", {"eventSource": "bedrock.amazonaws.com", "eventName": "GetModelInvocationLoggingConfiguration"}, True), ("aws_ai_log_checked_or_removed.yml", {"eventSource": "bedrock.amazonaws.com", "eventName": "InvokeModel"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_race():
    R = lab.run(300); c = [r["customers"] for r in R]
    assert c[0] == c[1] == 1 and R[0]["in"] == R[1]["in"] == 1 and max(c[2:5]) < 0.5 and c[3] < c[2] and c[5] == c[6] == 0 and R[5]["in"] == 1 and R[6]["in"] == 0 and R[5]["minute"] is None
