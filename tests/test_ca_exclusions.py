import datetime as dt
from test_session import load

ca = load("hunting/ca_exclusions.py")
stale = load("hunting/excluded_too_long.py")
lab = load("lab/exclusion-door/run.py")


def test_all_apps_policy_with_app_exclusion_is_flagged():
    rows = {r["name"]: r for r in ca.scan([
        {"name": "mfa-all", "includeUsers": ["All"], "includeApps": ["All"], "excludeApps": ["legacy"]},
        {"name": "clean", "includeUsers": ["All"], "includeApps": ["All"]},
    ])}
    assert any("all-apps policy with an app exclusion" in f for f in rows["mfa-all"]["flags"])
    assert rows["clean"]["flags"] == []


def test_disabled_policy_is_skipped():
    rows = ca.scan([{"name": "off", "state": "disabled", "includeApps": ["All"], "excludeApps": ["x"]}])
    assert rows == []


def test_all_users_policy_with_group_exclusion_is_flagged():
    rows = ca.scan([{"name": "p", "includeUsers": ["All"], "excludeGroups": ["travel"]}])
    assert any("all-users policy" in f for f in rows[0]["flags"])


def test_stale_and_self_joined_members_flagged():
    today = dt.date(2026, 12, 28)
    members = [
        {"group": "g", "user": "old", "added": "2026-01-01"},      # ~361 days
        {"group": "g", "user": "fresh", "added": "2026-12-20"},    # 8 days
        {"group": "g", "user": "joiner", "added": "2026-12-27", "self_joined": True},
    ]
    hits = {h["user"]: h for h in stale.look(members, 90, today)}
    assert "old" in hits and hits["old"]["stale"]
    assert "fresh" not in hits
    assert "joiner" in hits and hits["joiner"]["self_joined"]


def test_lab_excluded_app_skips_mfa_and_fix_closes_it():
    assert "excluded" in lab.evaluate(lab.POLICY_WITH_HOLE, "legacy-reporting")
    assert lab.evaluate(lab.POLICY_WITH_HOLE, "mail") == "MFA required"
    # the fixed policy requires MFA even for the formerly excluded app
    assert lab.evaluate(lab.POLICY_FIXED, "legacy-reporting") == "MFA required"
