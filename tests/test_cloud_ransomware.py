from test_session import load

post = load("hunting/kms_ransomware_posture.py")
hunt = load("hunting/reencrypt_hunt.py")
lab = load("lab/cloud-ransomware/run.py")


def test_posture_lock_identity_sorts_first():
    flags = post.scan({
        "identities": [{"name": "app", "can_read_data": True, "can_delete_key": True}],
        "immutable_backup_separate_account": False,
        "only_recovery_is_versioning": True,
    })
    assert "can read the data and" in flags[0]
    assert any("no immutable backup" in f for f in flags)


def test_posture_clean():
    flags = post.scan({
        "identities": [{"name": "app", "can_read_data": True, "can_delete_key": False, "can_reencrypt_foreign": False}],
        "immutable_backup_separate_account": True,
        "only_recovery_is_versioning": False,
    })
    assert flags == []


def test_hunt_key_deletion_sorts_first():
    hits = hunt.look({
        "normal_key": "kms-prod", "planned_lifecycle": False,
        "events": [
            {"type": "put", "count": 9000, "sse_key": "kms-attacker"},
            {"type": "schedule_key_deletion", "key": "kms-prod"},
        ],
    })
    assert len(hits) == 2
    assert "reversible countdown" in hits[0]["reason"]


def test_hunt_planned_lifecycle_passes_deletes():
    hits = hunt.look({
        "normal_key": "kms-prod", "planned_lifecycle": True,
        "events": [{"type": "delete_versions", "count": 9000, "versioning_suspended": False}],
    })
    assert hits == []


def test_hunt_reencryption_flagged():
    hits = hunt.look({"normal_key": "kms-prod", "events": [{"type": "put", "count": 500, "sse_key": "kms-attacker"}]})
    assert len(hits) == 1 and "re-encrypted" in hits[0]["reason"]


def test_lab_no_backup_no_cancel_loses_data():
    r = lab.attack(identity_can_destroy_key=True, immutable_backup=False, cancelled_in_time=False)
    assert r["recovered"] == 0


def test_lab_split_key_stops_lock():
    r = lab.attack(identity_can_destroy_key=False, immutable_backup=False, cancelled_in_time=False)
    assert r["locked"] == 0 and r["recovered"] == lab.OBJECTS


def test_lab_backup_recovers():
    assert lab.attack(identity_can_destroy_key=True, immutable_backup=True, cancelled_in_time=False)["recovered"] == lab.OBJECTS


def test_lab_cancel_recovers():
    assert lab.attack(identity_can_destroy_key=True, immutable_backup=False, cancelled_in_time=True)["recovered"] == lab.OBJECTS
