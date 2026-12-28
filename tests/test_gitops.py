from test_session import load

post = load("hunting/gitops_posture.py")
hunt = load("hunting/sync_approval_hunt.py")
lab = load("lab/gitops/run.py")


def test_posture_cluster_admin_sorts_first():
    flags = post.scan({"controller_cluster_admin": True, "branch_requires_review": False,
                       "signed_commits_required": False, "controller_verifies_signatures": False})
    assert len(flags) == 4
    assert flags[0].startswith("controller holds cluster-admin")


def test_posture_clean():
    flags = post.scan({"controller_cluster_admin": False, "branch_requires_review": True,
                       "signed_commits_required": True, "controller_verifies_signatures": True})
    assert flags == []


def test_posture_flags_missing_review():
    flags = post.scan({"controller_cluster_admin": False, "branch_requires_review": False,
                       "signed_commits_required": True, "controller_verifies_signatures": True})
    assert any("does not require review" in f for f in flags)


def test_hunt_unapproved_privileged_sorts_first():
    hits = hunt.look([
        {"type": "sync", "commit": "a1", "approved": True, "privileged": True},
        {"type": "sync", "commit": "b2", "approved": False, "privileged": True},
    ])
    assert len(hits) == 2
    assert "no matching approval" in hits[0]["reason"] and "privileged" in hits[0]["reason"]


def test_hunt_token_off_controller():
    hits = hunt.look([{"type": "token_use", "actor": "gitops-sa", "from": "pod"}])
    assert len(hits) == 1 and "not the controller" in hits[0]["reason"]


def test_hunt_quiet_when_approved_and_clean():
    hits = hunt.look([
        {"type": "sync", "commit": "ok", "approved": True, "privileged": False},
        {"type": "token_use", "actor": "gitops-sa", "from": "controller"},
    ])
    assert hits == []


def test_lab_no_guard_cluster_admin_takes_cluster():
    r = lab.attack(review_required=False, signatures_verified=False, controller_cluster_admin=True)
    assert r["applied"] and r["reach"] == lab.CLUSTER


def test_lab_review_blocks():
    assert lab.attack(review_required=True, signatures_verified=False, controller_cluster_admin=True)["applied"] is False


def test_lab_signature_blocks():
    assert lab.attack(review_required=False, signatures_verified=True, controller_cluster_admin=True)["applied"] is False


def test_lab_scoped_controller_contains():
    r = lab.attack(review_required=False, signatures_verified=False, controller_cluster_admin=False)
    assert r["applied"] and r["reach"] == 100
