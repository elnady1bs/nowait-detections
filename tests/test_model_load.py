from test_session import load

post = load("hunting/model_load_posture.py")
hunt = load("hunting/model_load_hunt.py")
lab = load("lab/model-load/run.py")


def test_posture_executing_format_sorts_first():
    flags = post.scan({"loads_executing_format": True, "sandbox_untrusted": False,
                       "provenance_verified": False, "alert_on_load_spawn": False})
    assert len(flags) == 4
    assert "runs code on load" in flags[0]


def test_posture_clean():
    flags = post.scan({"loads_executing_format": False, "sandbox_untrusted": True,
                       "provenance_verified": True, "alert_on_load_spawn": True})
    assert flags == []


def test_hunt_spawn_sorts_first():
    hits = hunt.look({"loads": [
        {"model": "hub/good", "spawned": False, "network": False, "source_verified": True},
        {"model": "hub/evil", "spawned": True, "network": False, "source_verified": False},
    ]})
    # evil: one spawn hit (rank 0) + one unverified hit (rank 1)
    assert hits[0]["rank"] == 0 and "hub/evil" in hits[0]["reason"]
    assert any("unverified source" in h["reason"] for h in hits)


def test_hunt_network_also_flags():
    hits = hunt.look({"loads": [{"model": "m", "spawned": False, "network": True, "source_verified": True}]})
    assert len(hits) == 1 and hits[0]["rank"] == 0


def test_hunt_clean():
    hits = hunt.look({"loads": [{"model": "m", "spawned": False, "network": False, "source_verified": True}]})
    assert hits == []


def test_lab_full_chain_steals():
    r = lab.load(safe_format=False, sandboxed=False, verified=False)
    assert r["loaded"] and r["ran"] and r["stole"]


def test_lab_provenance_refuses():
    r = lab.load(safe_format=False, sandboxed=False, verified=True)
    assert not r["loaded"] and not r["ran"] and not r["stole"]


def test_lab_safe_format_no_code():
    r = lab.load(safe_format=True, sandboxed=False, verified=False)
    assert r["loaded"] and not r["ran"] and not r["stole"]


def test_lab_sandbox_contains():
    r = lab.load(safe_format=False, sandboxed=True, verified=False)
    assert r["loaded"] and r["ran"] and not r["stole"]
