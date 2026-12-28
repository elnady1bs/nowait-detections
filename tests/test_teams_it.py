from test_session import load

post = load("hunting/teams_phish_posture.py")
hunt = load("hunting/mfa_abuse_hunt.py")
lab = load("lab/teams-it/run.py")


def test_posture_open_messaging_sorts_first():
    flags = post.scan({"external_messaging_restricted": False, "phishing_resistant_mfa": False,
                       "remote_tools_blocked": False, "trained_and_alerting": False})
    assert len(flags) == 4
    assert "open to outside messages" in flags[0]


def test_posture_clean():
    flags = post.scan({"external_messaging_restricted": True, "phishing_resistant_mfa": True,
                       "remote_tools_blocked": True, "trained_and_alerting": True})
    assert flags == []


def test_hunt_approval_without_signin_sorts_first():
    hits = hunt.look({
        "signins": [{"mfa_approved": True, "user_initiated": False}],
        "tool_launches": [{"tool": "AnyDesk", "after_chat": True}],
        "messages": [{"external": True, "poses_as_it": True}],
    })
    assert len(hits) == 3
    assert hits[0]["rank"] == 0 and "no sign-in the user started" in hits[0]["reason"]


def test_hunt_approval_with_signin_is_clean():
    hits = hunt.look({"signins": [{"mfa_approved": True, "user_initiated": True}]})
    assert hits == []


def test_hunt_clean():
    hits = hunt.look({
        "signins": [{"mfa_approved": True, "user_initiated": True}],
        "tool_launches": [{"tool": "SanctionedRMM", "after_chat": False}],
        "messages": [{"external": False, "poses_as_it": False}],
    })
    assert hits == []


def test_lab_full_chain_breaches():
    r = lab.run(external_restricted=False, phish_resistant_mfa=False, block_remote_tools=False)
    assert r["reached"] and r["mfa_approved"] and r["tool_installed"] and r["breached"]


def test_lab_restricting_messaging_stops_lure():
    r = lab.run(external_restricted=True, phish_resistant_mfa=False, block_remote_tools=False)
    assert not r["reached"] and not r["breached"]


def test_lab_hardened_mfa_alone_leaves_tool_path():
    r = lab.run(external_restricted=False, phish_resistant_mfa=True, block_remote_tools=False)
    assert r["reached"] and not r["mfa_approved"] and r["tool_installed"] and r["breached"]


def test_lab_both_payoffs_closed():
    r = lab.run(external_restricted=False, phish_resistant_mfa=True, block_remote_tools=True)
    assert r["reached"] and not r["breached"]
