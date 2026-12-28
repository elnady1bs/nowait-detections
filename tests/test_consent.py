import json, pathlib
import pytest
from test_all import matches, rule
from test_session import load

ROOT = pathlib.Path(__file__).parent.parent
yes, who, lab = load("hunting/app_yes_list.py"), load("policy/who_may_say_yes.py"), load("lab/consent-model/run.py")
ME = "11111111-0000-0000-0000-000000000000"
app = lambda i, name, home="9999", checked=False, **k: {"id": i, "appId": "app-" + i, "displayName": name, "appOwnerOrganizationId": home, "verifiedPublisher": {"verifiedPublisherId": "1" if checked else None}, **k}
said = lambda i, scope, person="p1", all_=False: {"clientId": i, "scope": scope, "consentType": "AllPrincipals" if all_ else "Principal", "principalId": None if all_ else person}


def test_list_of_yes():
    apps = [app("a", "Ad\u043ebe Reader"), app("b", "Calendar helper", checked=True), app("c", "Outlook", "f8cdef31-a31e-4b4a-93e4-5f571e91255a"), app("d", "Our app", ME), app("e", "Notes tool", checked=True), app("f", "Old one", accountEnabled=False)]
    g = [said("a", "openid Mail.Read offline_access"), said("b", "openid User.Read"), said("c", "Mail.Read"), said("d", "Mail.Read"), said("e", "Files.Read.All", all_=True), said("f", "Mail.Read")]
    r = yes.look(g, apps, ME, ["Adobe"]); assert [x["name"] for x in r] == ["Ad\u043ebe Reader", "Notes tool", "Old one"]
    t = " ".join(r[0]["why"]); assert r[0]["points"] == 10 and "other letters" in t and "nobody is signed in" in t and "only 1 person" in t; assert r[2]["points"] == 0


@pytest.mark.parametrize("name,real,twin", [("0365 Access", "O365", True), ("Shar\u0435p\u043ei\u043ft Cloud", "SharePoint", True), ("SharePoint Online", "SharePoint", False), ("Docu\u200bSign", "DocuSign", True), ("Zoom", "SharePoint", False)])
def test_names_with_other_letters(name, real, twin): assert any("other letters" in w for r in yes.look([said("a", "Mail.Read")], [app("a", name)], "", [real]) for w in r["why"]) is twin


def test_risky(): assert yes.risky("openid Mail.ReadBasic User.Read") == [] and yes.risky("IMAP.AccessAsUser.All mail.read") == ["IMAP.AccessAsUser.All", "mail.read"]


pol = lambda *a, **k: {"defaultUserRolePermissions": {"permissionGrantPoliciesAssigned": list(a)}, **k}


def test_who_may_say_yes():
    S = "ManagePermissionGrantsForSelf."
    assert who.look(pol(S + "microsoft-user-default-legacy"))[0][0] == 3 and who.look(pol("managePermissionGrantsForOwnedResource.x"))[0] == (0, "Nobody may say yes alone")
    assert who.look(pol(S + "ours"), {"isEnabled": True, "reviewers": [1]})[0][0] == 2 and who.look(pol(), {"isEnabled": False})[0][0] == 2 and who.look(pol(), {"isEnabled": True, "reviewers": []})[0][0] == 2
    assert who.look(pol(S + "microsoft-user-default-low", allowUserConsentForRiskyApps=True))[0][0] == 3
    assert who.look(json.loads((ROOT / "policy/user_consent_low.example.json").read_text()))[0][0] == 0


Y = '[{"modifiedProperties":[{"displayName":"ConsentAction.Permissions","newValue":"\\"[] => [[Id: x, Scope: %s offline_access]]\\""}]}]'


@pytest.mark.parametrize("name,event,want", [
    ("entra_person_lets_app_read_mail.yml", {"OperationName": "Consent to application", "TargetResources": Y % "Mail.Read"}, True), ("entra_person_lets_app_read_mail.yml", {"OperationName": "Consent to application", "TargetResources": Y % "User.Read"}, False), ("entra_person_lets_app_read_mail.yml", {"OperationName": "Add service principal", "TargetResources": Y % "Mail.Read"}, False),
    ("entra_rule_for_yes_is_changed.yml", {"OperationName": "Update authorization policy", "TargetResources": "PermissionGrantPolicyIdsAssignedToDefaultUserRole"}, True), ("entra_rule_for_yes_is_changed.yml", {"OperationName": "Update authorization policy", "TargetResources": "AllowInvitesFrom"}, False)])
def test_sigma(name, event, want): assert matches(rule(name), event) is want


def test_model_follows_the_table():
    a = lab.run()["alone"]; later = lambda s: tuple(a[s, k][1] for k in ("phone", "passkey phone", "server"))
    assert later("Nothing") == later("Users may not say yes any more") == (True, True, True) and later("The user changes the password") == (False, True, True) and later("Admin sets a new password (Entra portal)") == (False, False, True) and later("Admin ends all sessions") == (False,) * 3
    assert a["Admin ends all sessions", "server"][2] == "in, no question" and a["The app is deleted", "server"][2] == "in, after a question" and a["The app is switched off", "server"][2] == "refused" and all(v[0] for v in a.values())
    assert [v[2] for v in lab.run()["pairs"].values()] == ["in, after a question", "refused", "refused"]
