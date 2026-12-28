from test_session import load

post = load("hunting/ad_dc_posture.py")
hunt = load("hunting/rogue_dc_hunt.py")
lab = load("lab/rogue-dc/run.py")


def test_posture_broad_rights_sorts_first():
    flags = post.scan({"dc_registration_tiered": False, "replication_known_peers_only": False,
                       "state_log_reconciliation": False, "tier0_protected": False})
    assert len(flags) == 4
    assert "broadly held" in flags[0]


def test_posture_clean():
    flags = post.scan({"dc_registration_tiered": True, "replication_known_peers_only": True,
                       "state_log_reconciliation": True, "tier0_protected": True})
    assert flags == []


def test_hunt_unknown_peer_sorts_first():
    hits = hunt.look({
        "known_dcs": ["DC01", "DC02"],
        "replication": [{"source": "DC01"}, {"source": "WS-7"}],
        "priv_changes": [{"what": "added to Domain Admins", "logged": False}],
    })
    assert len(hits) == 2
    assert hits[0]["rank"] == 0 and "WS-7" in hits[0]["reason"]
    assert "no change-log record" in hits[1]["reason"]


def test_hunt_logged_change_is_clean():
    hits = hunt.look({
        "known_dcs": ["DC01"],
        "replication": [{"source": "DC01"}],
        "priv_changes": [{"what": "added to Domain Admins", "logged": True}],
    })
    assert hits == []


def test_hunt_clean():
    hits = hunt.look({"known_dcs": ["DC01", "DC02"], "replication": [{"source": "DC02"}]})
    assert hits == []


def test_lab_full_chain_silent_change():
    r = lab.run(dc_rights_tiered=False, known_peers_only=False, reconcile=False)
    assert r["registered"] and r["landed"] and not r["seen"]


def test_lab_tiered_rights_block_registration():
    r = lab.run(dc_rights_tiered=True, known_peers_only=False, reconcile=False)
    assert not r["registered"] and not r["landed"]


def test_lab_known_peers_refuse_push():
    r = lab.run(dc_rights_tiered=False, known_peers_only=True, reconcile=False)
    assert r["registered"] and not r["landed"] and r["seen"]


def test_lab_reconciliation_sees_landed_change():
    r = lab.run(dc_rights_tiered=False, known_peers_only=False, reconcile=True)
    assert r["registered"] and r["landed"] and r["seen"]
