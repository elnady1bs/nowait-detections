from test_session import load

post = load("hunting/vendor_role_posture.py")
hunt = load("hunting/vendor_assume_hunt.py")
lab = load("lab/vendor-deputy/run.py")


def test_posture_no_external_id_sorts_first():
    flags = post.scan({"external_id_required": False, "principal_pinned": False,
                       "least_privilege": False, "alert_on_odd_assume": False})
    assert len(flags) == 4
    assert "no ExternalId" in flags[0]


def test_posture_clean():
    flags = post.scan({"external_id_required": True, "principal_pinned": True,
                       "least_privilege": True, "alert_on_odd_assume": True})
    assert flags == []


def test_hunt_no_external_id_sorts_first():
    hits = hunt.look({
        "vendor_accounts": ["111111111111"],
        "assumes": [{"source": "111111111111", "external_id": False}],
        "copies": [{"to": "999999999999", "owned": False}],
    })
    assert hits[0]["rank"] == 0 and "no ExternalId" in hits[0]["reason"]
    assert any("you do not own" in h["reason"] for h in hits)


def test_hunt_non_vendor_source():
    hits = hunt.look({
        "vendor_accounts": ["111111111111"],
        "assumes": [{"source": "222222222222", "external_id": True}],
    })
    assert len(hits) == 1 and "not the vendor" in hits[0]["reason"]


def test_hunt_clean():
    hits = hunt.look({
        "vendor_accounts": ["111111111111"],
        "assumes": [{"source": "111111111111", "external_id": True}],
        "copies": [{"to": "333333333333", "owned": True}],
    })
    assert hits == []


def test_lab_confused_deputy_succeeds_without_controls():
    r = lab.assume(require_external_id=False, pin_principal=False, from_vendor=True, presents_external_id=False)
    assert r["assumed"]


def test_lab_external_id_stops_confused_deputy():
    r = lab.assume(require_external_id=True, pin_principal=False, from_vendor=True, presents_external_id=False)
    assert not r["assumed"]


def test_lab_principal_pin_stops_direct_assume():
    r = lab.assume(require_external_id=False, pin_principal=True, from_vendor=False, presents_external_id=False)
    assert not r["assumed"]


def test_lab_real_vendor_still_gets_in():
    r = lab.assume(require_external_id=True, pin_principal=True, from_vendor=True, presents_external_id=True)
    assert r["assumed"]
