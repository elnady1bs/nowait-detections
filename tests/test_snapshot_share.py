from test_session import load

post = load("hunting/backup_posture.py")
hunt = load("hunting/snapshot_share_hunt.py")
lab = load("lab/snapshot-share/run.py")


def test_posture_flags_all_three_exposures():
    flags = post.scan({
        "own_accounts": ["1111"],
        "buckets": [{"name": "db-backup", "is_backup": True, "block_public": False}],
        "snapshots": [{"name": "rds-nightly", "shared_to": ["9999"]}],
        "keys": [{"name": "backup-key", "is_backup": True, "grants": ["9999"]}],
    })
    assert len(flags) == 3
    # active exposure (a share out) sorts before the latent public-backup gap
    assert "shared to account 9999" in flags[0]
    assert "no Block Public Access" in flags[-1]


def test_posture_own_account_share_is_fine():
    flags = post.scan({
        "own_accounts": ["1111", "2222"],
        "buckets": [{"name": "db-backup", "is_backup": True, "block_public": True}],
        "snapshots": [{"name": "rds-nightly", "shared_to": ["2222"]}],
        "keys": [{"name": "backup-key", "is_backup": True, "grants": ["1111"]}],
    })
    assert flags == []


def test_posture_ignores_non_backup_key():
    flags = post.scan({
        "own_accounts": ["1111"],
        "keys": [{"name": "app-key", "is_backup": False, "grants": ["9999"]}],
    })
    assert flags == []


def test_hunt_flags_share_to_unknown_first():
    hits = hunt.look([
        {"name": "GetObjectBurst", "bucket": "db-backup", "count": 12000, "actor": "role/web", "usual": False},
        {"name": "ModifySnapshotAttribute", "added_account": "9999", "actor": "role/web"},
        {"name": "PutKeyPolicy", "key": "backup-key", "added_principal": "9999", "actor": "role/admin"},
    ], own_accounts=["1111"])
    assert len(hits) == 3
    assert "shared to account 9999" in hits[0]["reason"]  # the data leaving sorts first


def test_hunt_passes_share_to_own_account():
    hits = hunt.look([{"name": "ModifyDBSnapshotAttribute", "added_account": "1111", "actor": "role/dr"}],
                     own_accounts=["1111"])
    assert hits == []


def test_hunt_ignores_usual_backup_read():
    hits = hunt.look([{"name": "GetObjectBurst", "bucket": "db-backup", "count": 12000, "actor": "role/sync", "usual": True}],
                     own_accounts=["1111"])
    assert hits == []


def test_lab_no_controls_leaks_everything():
    r = lab.attack(backup_public=True, share_allowed=True, backup_encrypted_own_key=False)
    assert r["records"] == lab.TOTAL_RECORDS


def test_lab_locked_and_restricted_takes_nothing():
    r = lab.attack(backup_public=False, share_allowed=False, backup_encrypted_own_key=False)
    assert r["records"] == 0


def test_lab_own_key_makes_shared_snapshot_a_brick():
    r = lab.attack(backup_public=False, share_allowed=True, backup_encrypted_own_key=True)
    assert r["records"] == 0 and "unreadable without the key" in r["note"]
