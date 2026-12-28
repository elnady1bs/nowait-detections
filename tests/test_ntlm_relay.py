from test_session import load
post = load("hunting/ad_relay_posture.py")
hunt = load("hunting/dcsync_hunt.py")
lab = load("lab/ntlm-relay/run.py")

def test_posture_flags_all_three_conditions():
    flags = post.scan({
        "services": [{"name": "dc1-ldap", "signing_required": False}],
        "ous": [{"name": "Workstations", "llmnr_disabled": False}],
        "principals": [{"name": "svc-backup", "is_dc": False, "has_replication": True}],
    })
    assert len(flags) == 3
    assert any("replication rights and is NOT" in f for f in flags)

def test_posture_clean_domain():
    flags = post.scan({
        "services": [{"name": "dc1-ldap", "signing_required": True}],
        "ous": [{"name": "Workstations", "llmnr_disabled": True}],
        "principals": [{"name": "DC1", "is_dc": True, "has_replication": True}],
    })
    assert flags == []

def test_hunt_flags_non_dc_replication():
    hits = hunt.look([{"type": "replication", "source": "wks-7", "is_dc": False}])
    assert len(hits) == 1 and "DCSync" in hits[0]["reason"]

def test_hunt_flags_poisoning():
    hits = hunt.look([{"type": "name_answer", "source": "wks-7", "owns_name": False}])
    assert len(hits) == 1 and "poisoning" in hits[0]["reason"]

def test_hunt_ignores_legit_dc_replication():
    hits = hunt.look([{"type": "replication", "source": "DC2", "is_dc": True}])
    assert hits == []

def test_hunt_sorts_dcsync_first():
    hits = hunt.look([
        {"type": "name_answer", "source": "a", "owns_name": False},
        {"type": "replication", "source": "b", "is_dc": False},
    ])
    assert "DCSync" in hits[0]["reason"]

def test_lab_signing_refuses_relay():
    assert lab.attack(llmnr_on=True, directory_signed=False, replication_on_dcs_only=False)["hashes"] == 5000
    assert not lab.attack(llmnr_on=True, directory_signed=True, replication_on_dcs_only=False)["relayed"]
    landed = lab.attack(llmnr_on=True, directory_signed=False, replication_on_dcs_only=True)
    assert landed["relayed"] and landed["hashes"] == 0
