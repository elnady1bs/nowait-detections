from test_session import load

post = load("hunting/image_trust_posture.py")
hunt = load("hunting/image_digest_hunt.py")
lab = load("lab/image-swap/run.py")


def test_posture_deploy_by_tag_sorts_first():
    flags = post.scan({"deploys_by_tag": True, "admission_checks_signed_digest": False,
                       "tags_immutable": False, "alert_on_digest_mismatch": False})
    assert len(flags) == 4
    assert "deploys by a movable tag" in flags[0]


def test_posture_clean():
    flags = post.scan({"deploys_by_tag": False, "admission_checks_signed_digest": True,
                       "tags_immutable": True, "alert_on_digest_mismatch": True})
    assert flags == []


def test_hunt_digest_mismatch_sorts_first():
    hits = hunt.look({
        "workloads": [
            {"name": "web", "signed_digest": "sha256:aaa", "running_digest": "sha256:aaa"},
            {"name": "api", "signed_digest": "sha256:bbb", "running_digest": "sha256:evil"},
        ],
        "registry_events": [{"type": "tag_move", "ref": "api:v1.4"}],
    })
    assert len(hits) == 2
    assert hits[0]["rank"] == 0 and "api" in hits[0]["reason"] and "not the signed digest" in hits[0]["reason"]
    assert "tag_move" in hits[1]["reason"]


def test_hunt_unexpected_pusher():
    hits = hunt.look({
        "workloads": [{"name": "web", "signed_digest": "sha256:a", "running_digest": "sha256:a"}],
        "expected_pushers": ["ci-build"],
        "pushes": [{"by": "leaked-token", "ref": "web:latest"}],
    })
    assert len(hits) == 1 and "leaked-token" in hits[0]["reason"]


def test_hunt_clean():
    hits = hunt.look({
        "workloads": [{"name": "web", "signed_digest": "sha256:a", "running_digest": "sha256:a"}],
        "expected_pushers": ["ci-build"],
        "pushes": [{"by": "ci-build", "ref": "web:latest"}],
    })
    assert hits == []


def test_lab_full_chain_runs_swap():
    r = lab.deploy(immutable_tags=False, pin_digest=False, verify_signed_digest=False)
    assert r["moved"] and r["ran_swapped"]


def test_lab_immutable_tags_stop_the_move():
    r = lab.deploy(immutable_tags=True, pin_digest=False, verify_signed_digest=False)
    assert not r["moved"] and not r["ran_swapped"]


def test_lab_digest_pin_ignores_the_move():
    r = lab.deploy(immutable_tags=False, pin_digest=True, verify_signed_digest=False)
    assert r["moved"] and not r["ran_swapped"]


def test_lab_admission_refuses_the_swap():
    r = lab.deploy(immutable_tags=False, pin_digest=False, verify_signed_digest=True)
    assert r["moved"] and not r["ran_swapped"]
