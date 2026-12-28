from test_session import load

post = load("hunting/app_owner_posture.py")
hunt = load("hunting/credential_chain_hunt.py")
lab = load("lab/app-owner/run.py")


def test_posture_tenant_wide_write_owner_sorts_first():
    flags = post.scan({"apps": [
        {"name": "read-app", "permissions": ["Directory.Read.All", "Application.ReadWrite.All"], "user_owners": ["bob"]},
        {"name": "write-app", "permissions": ["Directory.ReadWrite.All"], "user_owners": ["alice"]},
    ]})
    assert any("tenant-wide write" in f for f in flags)
    assert "tenant-wide write" in flags[0]


def test_posture_ignores_unprivileged_app():
    flags = post.scan({"apps": [{"name": "small", "permissions": ["User.Read"], "user_owners": ["carol"]}]})
    assert flags == []


def test_posture_flags_role_assignable():
    flags = post.scan({"apps": [{"name": "svc", "permissions": ["Directory.ReadWrite.All"], "user_owners": [], "role_assignable": True}]})
    assert any("can be assigned a directory role" in f for f in flags)


def test_hunt_full_chain_sorts_first():
    hits = hunt.look({
        "privileged_apps": ["sync-app", "other"],
        "planned_rotations": [],
        "events": [
            {"type": "role_grant", "app": "other", "target": "x"},
            {"type": "add_credential", "app": "sync-app", "at": "2026-12-28T02:00"},
            {"type": "sp_signin", "app": "sync-app", "at": "2026-12-28T02:04"},
            {"type": "role_grant", "app": "sync-app", "target": "evil-sp"},
        ],
    })
    assert hits[0]["app"] == "sync-app" and hits[0]["full_chain"] is True
    assert "evil-sp" in hits[0]["reason"]


def test_hunt_planned_rotation_is_passed():
    hits = hunt.look({
        "privileged_apps": ["sync-app"],
        "planned_rotations": ["sync-app@2026-12-28"],
        "events": [{"type": "add_credential", "app": "sync-app", "at": "2026-12-28T02:00"}],
    })
    assert hits == []


def test_hunt_ignores_unprivileged_app():
    hits = hunt.look({
        "privileged_apps": [],
        "events": [{"type": "add_credential", "app": "trivial", "at": "2026-12-28T02:00"},
                   {"type": "sp_signin", "app": "trivial", "at": "2026-12-28T02:01"}],
    })
    assert hits == []


def test_lab_full_path_crowns_itself():
    r = lab.attack(app_tenant_wide=True, owner_can_add_secret=True, role_assignable=True)
    assert r["reached"] == lab.DIRECTORY and r["role"] is True


def test_lab_least_privilege_reaches_little():
    r = lab.attack(app_tenant_wide=False, owner_can_add_secret=True, role_assignable=True)
    assert r["reached"] == 50 and r["role"] is False


def test_lab_separated_key_blocks_it():
    r = lab.attack(app_tenant_wide=True, owner_can_add_secret=False, role_assignable=True)
    assert r["reached"] == 0 and r["role"] is False


def test_lab_no_role_to_sp_stops_persistence():
    r = lab.attack(app_tenant_wide=True, owner_can_add_secret=True, role_assignable=False)
    assert r["reached"] == lab.DIRECTORY and r["role"] is False
