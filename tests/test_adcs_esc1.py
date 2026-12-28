from test_session import load

post = load("hunting/adcs_template_posture.py")
hunt = load("hunting/cert_forgery_hunt.py")
lab = load("lab/adcs-esc1/run.py")


def test_posture_esc1_sorts_first():
    flags = post.scan({
        "ca_key_exportable": True, "issuance_auditing": False,
        "templates": [
            {"name": "WebServer", "client_auth": True, "requester_supplies_subject": True, "any_user_enroll": False, "manager_approval": True},
            {"name": "User", "client_auth": True, "any_user_enroll": True, "requester_supplies_subject": True, "manager_approval": False},
        ],
    })
    assert "ESC1" in flags[0]
    assert any("CA private key is exportable" in f for f in flags)
    assert any("issuance auditing is off" in f for f in flags)


def test_posture_clean():
    flags = post.scan({
        "ca_key_exportable": False, "issuance_auditing": True,
        "templates": [{"name": "User", "client_auth": True, "any_user_enroll": True, "requester_supplies_subject": False, "manager_approval": False}],
    })
    assert flags == []


def test_hunt_mismatch_sorts_first():
    hits = hunt.look({
        "enrolment_agents": ["svc-enroll"], "privileged": ["admin"],
        "events": [
            {"type": "pkinit", "account": "admin", "host": "WS-99", "usual_hosts": ["DC1"]},
            {"type": "issue", "requester": "user7", "subject": "admin"},
        ],
    })
    assert len(hits) == 2
    assert "names admin as its subject" in hits[0]["reason"]


def test_hunt_enrolment_agent_is_passed():
    hits = hunt.look({
        "enrolment_agents": ["svc-enroll"], "privileged": ["admin"],
        "events": [{"type": "issue", "requester": "svc-enroll", "subject": "admin"}],
    })
    assert hits == []


def test_hunt_ca_key_export():
    hits = hunt.look({"events": [{"type": "ca_key_export"}]})
    assert len(hits) == 1 and "golden certificate" in hits[0]["reason"]


def test_lab_esc1_issues():
    r = lab.enrol_and_use(requester_names_subject=True, approval_required=False, response="reset_password")
    assert r["issued"] and r["admin"]  # reset did not evict


def test_lab_revoke_evicts_reset_does_not():
    assert lab.enrol_and_use(requester_names_subject=True, approval_required=False, response="revoke_certificate")["admin"] is False
    assert lab.enrol_and_use(requester_names_subject=True, approval_required=False, response="reset_password")["admin"] is True


def test_lab_fixed_template_blocks_issue():
    r = lab.enrol_and_use(requester_names_subject=False, approval_required=False, response="reset_password")
    assert r["issued"] is False


def test_lab_approval_blocks_on_demand():
    assert lab.enrol_and_use(requester_names_subject=True, approval_required=True, response="reset_password")["issued"] is False
