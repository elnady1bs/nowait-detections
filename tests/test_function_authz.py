from test_session import load

post = load("hunting/function_authz_posture.py")
hunt = load("hunting/role_gap_hunt.py")
lab = load("lab/function-authz/run.py")


def test_posture_open_admin_sorts_first():
    flags = post.scan({"routes": [
        {"path": "/health", "admin": False, "authz": "none"},
        {"path": "/admin/users", "admin": True, "authz": "none"},
    ]})
    assert len(flags) == 2
    assert flags[0].startswith("admin endpoint /admin/users")


def test_posture_ui_only_is_flagged():
    flags = post.scan({"routes": [{"path": "/admin/export", "admin": True, "authz": "ui_only"}]})
    assert any("gated only in the UI" in f for f in flags)


def test_posture_role_checked_is_clean():
    flags = post.scan({"routes": [{"path": "/admin/users", "admin": True, "authz": "role"}]})
    assert flags == []


def test_hunt_self_promote_sorts_first():
    hits = hunt.look([
        {"path": "/admin/export", "caller": "u42", "caller_role": "user", "required_role": "admin", "status": 200},
        {"path": "/admin/users/u42/role", "caller": "u42", "caller_role": "user", "required_role": "admin", "status": 200, "target": "u42"},
    ])
    assert len(hits) == 2
    assert "promoted its own account" in hits[0]["reason"]


def test_hunt_403_is_not_flagged():
    hits = hunt.look([
        {"path": "/admin/users", "caller": "u42", "caller_role": "user", "required_role": "admin", "status": 403},
    ])
    assert hits == []


def test_hunt_legit_admin_is_quiet():
    hits = hunt.look([
        {"path": "/admin/users", "caller": "a1", "caller_role": "admin", "required_role": "admin", "status": 200},
    ])
    assert hits == []


def test_lab_no_check_promotes():
    assert lab.call(server_checks_role=False, admin_reachable=True, step_up_required=False)["allowed"] is True


def test_lab_server_check_refuses():
    assert lab.call(server_checks_role=True, admin_reachable=True, step_up_required=False)["allowed"] is False


def test_lab_unreachable_and_stepup_refuse():
    assert lab.call(server_checks_role=False, admin_reachable=False, step_up_required=False)["allowed"] is False
    assert lab.call(server_checks_role=False, admin_reachable=True, step_up_required=True)["allowed"] is False
