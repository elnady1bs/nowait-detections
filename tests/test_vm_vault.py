from test_session import load

post = load("hunting/vault_identity_posture.py")
hunt = load("hunting/vault_read_hunt.py")
lab = load("lab/vm-vault/run.py")


def test_posture_wildcard_sorts_first():
    flags = post.scan({"wildcard_vault_grant": True, "imdsv2_required": False,
                       "secrets_short_lived": False, "per_identity_read_alert": False})
    assert len(flags) == 4
    assert "whole vault" in flags[0]


def test_posture_clean():
    flags = post.scan({"wildcard_vault_grant": False, "imdsv2_required": True,
                       "secrets_short_lived": True, "per_identity_read_alert": True})
    assert flags == []


def test_hunt_new_secret_sorts_first():
    hits = hunt.look({
        "baseline": {"web-vm": {"secrets": ["db-pass"], "max": 3}},
        "reads": [
            {"identity": "web-vm", "secret": "db-pass"},
            {"identity": "web-vm", "secret": "stripe-key"},
        ],
    })
    assert len(hits) == 1
    assert "stripe-key" in hits[0]["reason"] and "outside its normal set" in hits[0]["reason"]


def test_hunt_burst_flagged():
    hits = hunt.look({
        "baseline": {"web-vm": {"secrets": ["a", "b", "c", "d"], "max": 2}},
        "reads": [{"identity": "web-vm", "secret": s} for s in ["a", "b", "c", "d"]],
    })
    # all four are in the normal set, so no new-secret hits; the count 4 > max 2 is the burst
    assert any("above its normal 2" in h["reason"] for h in hits)
    assert all("outside its normal set" not in h["reason"] for h in hits)


def test_hunt_metadata_caller_flagged():
    hits = hunt.look({
        "baseline": {"web-vm": {"secrets": ["db-pass"], "max": 5}},
        "reads": [{"identity": "web-vm", "secret": "db-pass"}],
        "metadata_expected": ["app-sdk"],
        "metadata_calls": [{"identity": "web-vm", "caller": "link-preview"}],
    })
    assert len(hits) == 1 and "link-preview" in hits[0]["reason"]


def test_hunt_clean():
    hits = hunt.look({
        "baseline": {"web-vm": {"secrets": ["db-pass"], "max": 3}},
        "reads": [{"identity": "web-vm", "secret": "db-pass"}],
        "metadata_expected": ["app-sdk"],
        "metadata_calls": [{"identity": "web-vm", "caller": "app-sdk"}],
    })
    assert hits == []


def test_lab_full_chain_drains_vault():
    r = lab.steal(imdsv2=False, scoped=False)
    assert r["token"] and r["breached"] and r["secrets"] == "all"


def test_lab_imdsv2_stops_the_token():
    r = lab.steal(imdsv2=True, scoped=False)
    assert not r["token"] and not r["breached"] and r["secrets"] == "none"


def test_lab_scope_bounds_the_read():
    r = lab.steal(imdsv2=False, scoped=True)
    assert r["token"] and not r["breached"] and r["secrets"] == "one"
