from test_session import load

post = load("hunting/key_hygiene_posture.py")
hunt = load("hunting/leaked_key_hunt.py")
lab = load("lab/notebook-key/run.py")


def test_posture_downloadable_keys_sort_first():
    flags = post.scan({"downloadable_keys_allowed": True, "secret_scanning": False,
                       "least_privilege": False, "alert_on_new_source": False})
    assert len(flags) == 4
    assert "downloadable keys are allowed" in flags[0]


def test_posture_clean():
    flags = post.scan({"downloadable_keys_allowed": False, "secret_scanning": True,
                       "least_privilege": True, "alert_on_new_source": True})
    assert flags == []


def test_hunt_repo_finding_sorts_first():
    hits = hunt.look({
        "known_sources": ["10.0.0.0/8"],
        "repo_findings": [{"where": "git history of app-repo"}],
        "usages": [{"source": "203.0.113.5"}],
        "copies": [{"to": "999999999999", "owned": False}],
    })
    assert hits[0]["rank"] == 0 and "found in" in hits[0]["reason"]
    assert any("new source" in h["reason"] for h in hits)
    assert any("you do not own" in h["reason"] for h in hits)


def test_hunt_known_source_clean():
    hits = hunt.look({"known_sources": ["10.0.0.0/8"], "usages": [{"source": "10.0.0.0/8"}]})
    assert hits == []


def test_hunt_clean():
    hits = hunt.look({"known_sources": ["10.0.0.0/8"], "usages": [{"source": "10.0.0.0/8"}],
                      "copies": [{"to": "self", "owned": True}]})
    assert hits == []


def test_lab_full_chain_harvests_lake():
    r = lab.run(short_lived_identity=False, secret_scanning=False, least_privilege=False)
    assert r["key_exists"] and r["used"] and r["harvested"]


def test_lab_short_lived_no_key():
    r = lab.run(short_lived_identity=True, secret_scanning=False, least_privilege=False)
    assert not r["key_exists"] and not r["used"]


def test_lab_scanner_catches_before_use():
    r = lab.run(short_lived_identity=False, secret_scanning=True, least_privilege=False)
    assert r["key_exists"] and not r["used"] and not r["harvested"]


def test_lab_least_privilege_bounds_read():
    r = lab.run(short_lived_identity=False, secret_scanning=False, least_privilege=True)
    assert r["used"] and r["read"] == "one bucket" and not r["harvested"]
