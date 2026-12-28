import importlib.util, json, pathlib, shutil
import pytest
from test_all import matches, rule

ROOT = pathlib.Path(__file__).parent.parent


def load(p):
    s = importlib.util.spec_from_file_location(p.replace("/", "_"), ROOT / p); m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


story = load("hunting/device_code_story.py"); U = "mona@example.com"


def sign(t, **k): return {"createdDateTime": f"2026-12-0{t}Z", "userPrincipalName": U, "appDisplayName": "Microsoft Office", "ipAddress": "192.0.2.7", "status": {"errorCode": 0}, **k}
def audit(t, op, name=None, **k): return {"activityDateTime": f"2026-12-0{t}Z", "activityDisplayName": op, "initiatedBy": {"user": {"userPrincipalName": U}}, "targetResources": [{"displayName": name}] if name else [], **k}


CASE = [sign("1T10:00:00", authenticationProtocol="deviceCode", appDisplayName="Microsoft Authentication Broker"), audit("1T10:00:20.1234567", "Register device", "MH-51FB898341CEA47A"), audit("1T10:07:00", "Update StsRefreshTokenValidFrom Timestamp"),
        sign("1T16:30:00", deviceDetail={"displayName": "MH-51FB898341CEA47A"}), sign("1T09:00:00", deviceDetail={"displayName": "LAPTOP-7"})]


def tell(r, **k): return story.stories(story.read(r)[0], **k)


def test_story():
    s = tell(CASE)[U]
    assert s["sure"] and s["devices"] == ["MH-51FB898341CEA47A"] and len(s["back"]) == 1 and s["todo"][0].startswith("delete the device") and s["todo"].index("end all sessions") < s["todo"].index("then give a new password")
    assert "LAPTOP-7" not in json.dumps([e[3] for e in s["line"]])
    assert tell([*CASE, audit("1T17:00:00", "Delete device", "MH-51FB898341CEA47A")])[U]["devices"] == []


def test_normal_people():
    assert tell([audit("1T10:00:00", "Register device", "LAPTOP-9"), sign("1T10:01:00", deviceDetail={"displayName": "LAPTOP-9"})]) == {}  # a new laptop without a code
    s = tell([CASE[0]])[U]; assert not s["sure"]  # a code alone is a question
    assert tell([sign("1T10:00:00", authenticationProtocol="deviceCode", status={"errorCode": 53003})]) == {}  # it was blocked
    assert not tell([CASE[0], audit("1T14:00:00", "Register device", "LAPTOP-9")])[U]["sure"]


def test_log_analytics_form(tmp_path):
    a = {"TimeGenerated": "2026-12-01T10:00:00Z", "UserPrincipalName": "Mona@example.com", "AppDisplayName": "x", "AuthenticationProtocol": "none", "OriginalTransferMethod": "Device code flow", "ResultType": "0", "DeviceDetail": "{}", "IPAddress": "192.0.2.1"}
    b = {"TimeGenerated": "2026-12-01T10:01:00Z", "OperationName": "Add device", "InitiatedBy": json.dumps({"user": {"userPrincipalName": U}}), "TargetResources": json.dumps([{"displayName": "DESKTOP-1"}]), "AdditionalDetails": "[]"}
    f = tmp_path / "x.json"; f.write_text("\n".join(map(json.dumps, (a, b)))); s = tell(story.rows(str(f)))
    assert s[U]["devices"] == ["DESKTOP-1"] and story.read([{"x": 1}]) == ([], 1)


@pytest.mark.parametrize("name,event,want", [
    ("entra_new_device_from_known_tool.yml", {"OperationName": "Register device", "TargetResources": '[{"displayName":"MH-51FB898341CEA47A"}]'}, True),
    ("entra_new_device_from_known_tool.yml", {"OperationName": "Add device", "TargetResources": '[{"displayName":"PC","v":"10.0.19041.928"}]'}, True),
    ("entra_new_device_from_known_tool.yml", {"OperationName": "Register device", "TargetResources": '[{"displayName":"LAPTOP-7"}]'}, False),
    ("entra_new_device_from_known_tool.yml", {"OperationName": "Delete device", "TargetResources": '[{"displayName":"MH-51FB898341CEA47A"}]'}, False),
    ("entra_short_code_for_new_device.yml", {"AuthenticationProtocol": "deviceCode", "AppDisplayName": "Microsoft Authentication Broker", "ResultType": "0"}, True),
    ("entra_short_code_for_new_device.yml", {"AuthenticationProtocol": "none", "AppDisplayName": "Microsoft Authentication Broker", "ResultType": "0"}, False)])
def test_rules(name, event, want):
    assert matches(rule(name), event) is want


def test_policy_only_reports():
    p = json.loads((ROOT / "policy/block_device_code.report_only.json").read_text())
    assert p["state"] == "enabledForReportingButNotEnforced" and p["conditions"]["users"]["excludeGroups"] and p["conditions"]["authenticationFlows"]["transferMethods"] == "deviceCodeFlow"


def test_lab():
    pytest.importorskip("playwright"); pytest.importorskip("cryptography")
    if not any(map(shutil.which, ("google-chrome", "chromium", "chrome"))): pytest.skip("no Chrome")
    got = {n: "".join("x" if v == "in" else "." for v in r.values()) for n, r in load("lab/session-theft/run.py").main()}
    assert list(got.values()) == ["xxx", ".xx", "..x", "..."]


def test_access_rules():
    c = load("policy/check_access_rules.py"); p = json.loads((ROOT / "policy/block_device_code.report_only.json").read_text())
    assert [x for x in c.holes(p) if "count" not in x] == ["it only reports"]
    p["state"] = "enabled"; assert [x for x in c.holes(p) if "count" not in x] == []
    p["conditions"]["applications"]["includeApplications"] = ["Office365"]; assert any("new computers" in x for x in c.holes(p))
    assert c.check([{"displayName": "MFA for all", "conditions": {}}]) == []
